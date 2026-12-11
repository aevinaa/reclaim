// Package gateway is the browser-facing operator gateway (ARCHITECTURE_V2 §6.4):
// HTTPS, login against the EA-signed directory, server-side sessions, CSRF, an
// RBAC pre-check, and forwarding to the coordinator (and payment-api for the
// payment test) over mTLS with a short-lived, request-bound session assertion
// that carries NO roles. The gateway never holds operator keys.
package gateway

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/phoenixmesh/phoenixmesh/internal/ea"
	"github.com/phoenixmesh/phoenixmesh/internal/httpx"
	"github.com/phoenixmesh/phoenixmesh/internal/proto"
	"github.com/phoenixmesh/phoenixmesh/internal/sig"
)

const (
	CookieName      = "__Host-reclaim"
	IdleTimeout     = 15 * time.Minute
	AbsoluteTimeout = 8 * time.Hour
	MaxFailures     = 10
	FailureWindow   = 15 * time.Minute
	LockoutDuration = 15 * time.Minute
)

type session struct {
	ID       string
	Operator string
	CSRF     string
	AuthTime time.Time
	LastSeen time.Time
}

type Options struct {
	Bundle       func() *ea.Bundle
	Allow        func(pkg string, input any) bool
	AssertionKey ed25519.PrivateKey
	Coordinator  string       // https://host:port of the coordinator
	Payment      string       // https://host:port of payment-api
	Client       *http.Client // mTLS client (gateway identity)
	StreamClient *http.Client // same, without overall timeout (SSE)
	ConsoleDir   string
	Origin       string // e.g. https://127.0.0.1:8443
	Lab          bool
	Now          func() time.Time
}

type Gateway struct {
	o        Options
	mu       sync.Mutex
	sessions map[string]*session
	failures map[string][]time.Time
	locked   map[string]time.Time
}

func New(o Options) *Gateway {
	if o.Now == nil {
		o.Now = time.Now
	}
	return &Gateway{o: o, sessions: map[string]*session{}, failures: map[string][]time.Time{}, locked: map[string]time.Time{}}
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// ---------------- login throttling ----------------

func (g *Gateway) lockedLocked(key string, now time.Time) bool {
	if t, ok := g.locked[key]; ok {
		if now.Before(t) {
			return true
		}
		delete(g.locked, key)
	}
	return false
}

func (g *Gateway) failLocked(key string, now time.Time) {
	var keep []time.Time
	for _, t := range g.failures[key] {
		if now.Sub(t) < FailureWindow {
			keep = append(keep, t)
		}
	}
	keep = append(keep, now)
	g.failures[key] = keep
	if len(keep) >= MaxFailures {
		g.locked[key] = now.Add(LockoutDuration)
		g.failures[key] = nil
		slog.Warn("login locked out", "key", key)
	}
}

func clientIP(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

func (g *Gateway) login(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&in); err != nil {
		httpx.Error(w, http.StatusBadRequest, errors.New("invalid request"))
		return
	}
	now := g.o.Now()
	acct, ip := "acct:"+in.Username, "ip:"+clientIP(r)
	g.mu.Lock()
	if g.lockedLocked(acct, now) || g.lockedLocked(ip, now) {
		g.mu.Unlock()
		httpx.Error(w, http.StatusTooManyRequests, errors.New("too many failed attempts; try again in 15 minutes"))
		return
	}
	g.mu.Unlock()
	op, ok := g.o.Bundle().Directory.Find(in.Username)
	good := ok && op.Status == ea.StatusActive && op.Password.Check(in.Password)
	if !ok {
		// Spend comparable time for unknown accounts.
		_ = ea.PasswordVerifier{Salt: "AAAAAAAAAAAAAAAAAAAAAA", Iterations: ea.PBKDF2Iter, Hash: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}.Check(in.Password)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if !good {
		g.failLocked(acct, now)
		g.failLocked(ip, now)
		httpx.Error(w, http.StatusUnauthorized, errors.New("invalid username or password"))
		return
	}
	delete(g.failures, acct)
	// Session ID is rotated at every login (a fresh 256-bit value).
	s := &session{ID: randHex(32), Operator: op.ID, CSRF: randHex(32), AuthTime: now, LastSeen: now}
	g.sessions[s.ID] = s
	http.SetCookie(w, &http.Cookie{Name: CookieName, Value: s.ID, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	slog.Info("operator logged in", "operator", op.ID)
	httpx.JSON(w, http.StatusOK, g.sessionInfoLocked(s))
}

func (g *Gateway) sessionInfoLocked(s *session) map[string]any {
	o, _ := g.o.Bundle().Directory.Find(s.Operator)
	return map[string]any{"operator_id": o.ID, "display_name": o.DisplayName, "roles": o.Roles, "permissions": ea.Permissions(o.Roles),
		"csrf_token": s.CSRF, "lab_mode": g.o.Lab, "idle_expires_at": proto.FormatTime(s.LastSeen.Add(IdleTimeout)),
		"absolute_expires_at": proto.FormatTime(s.AuthTime.Add(AbsoluteTimeout)), "note": "Permissions are for display only; every service re-checks them."}
}

// current returns the valid session for r, enforcing idle and absolute timeouts.
func (g *Gateway) current(r *http.Request) *session {
	c, err := r.Cookie(CookieName)
	if err != nil {
		return nil
	}
	now := g.o.Now()
	g.mu.Lock()
	defer g.mu.Unlock()
	s := g.sessions[c.Value]
	if s == nil {
		return nil
	}
	if now.Sub(s.LastSeen) > IdleTimeout || now.Sub(s.AuthTime) > AbsoluteTimeout {
		delete(g.sessions, s.ID)
		return nil
	}
	if o, ok := g.o.Bundle().Directory.Find(s.Operator); !ok || o.Status != ea.StatusActive {
		delete(g.sessions, s.ID)
		return nil
	}
	s.LastSeen = now
	return s
}

func (g *Gateway) logout(w http.ResponseWriter, r *http.Request) {
	if s := g.current(r); s != nil {
		g.mu.Lock()
		delete(g.sessions, s.ID)
		g.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: CookieName, Value: "", Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: -1})
	httpx.JSON(w, http.StatusOK, map[string]string{"status": "logged out"})
}

// ---------------- RBAC pre-check (§16.1) ----------------

type routeRule struct {
	method, prefix string
	perms          []string
}

var rules = []routeRule{
	{"GET", "/api/v2/state", []string{"incident:view"}},
	{"GET", "/api/v2/incidents", []string{"incident:view"}},
	{"GET", "/api/v2/epochs/", []string{"incident:view"}},
	{"GET", "/api/v2/peers", []string{"peer:view"}},
	{"GET", "/api/v2/capsule", []string{"incident:view"}},
	{"GET", "/api/v2/revocations", []string{"incident:view"}},
	{"GET", "/api/v2/issuers", []string{"incident:view"}},
	{"GET", "/api/v2/audit", []string{"audit:read"}},
	{"GET", "/api/v2/events", []string{"audit:read"}},
	{"POST", "/api/v2/audit/verify", []string{"audit:verify"}},
	{"POST", "/api/v2/incidents", []string{"incident:declare"}}, // approve/reject refined below
	{"POST", "/api/v2/epochs/", []string{"recovery:revoke"}},
	{"POST", "/api/v2/issuers/", []string{"issuer:declare-compromise"}},
	{"POST", "/api/v2/lab/", []string{"simulation:run"}},
	{"POST", "/api/v2/payment-test", []string{"payment:test"}},
	{"POST", "/api/v2/sign-requests", nil}, // depends on the action (checked below and by the coordinator)
}

var actionPerms = map[string][]string{"declare": {"incident:declare"}, "approve": {"recovery:approve"}, "reject": {"recovery:approve"},
	"revoke": {"recovery:revoke"}, "issuer-compromise": {"issuer:declare-compromise"}}

func requiredFor(method, path string, body []byte) ([]string, bool) {
	if method == "POST" && strings.HasPrefix(path, "/api/v2/incidents/") && (strings.HasSuffix(path, "/approve") || strings.HasSuffix(path, "/reject")) {
		return []string{"recovery:approve"}, true
	}
	if method == "POST" && path == "/api/v2/sign-requests" {
		var in struct {
			Action string `json:"action"`
		}
		_ = json.Unmarshal(body, &in)
		p, ok := actionPerms[in.Action]
		return p, ok
	}
	for _, r := range rules {
		if r.method == method && (path == r.prefix || strings.HasPrefix(path, strings.TrimSuffix(r.prefix, "/")+"/") || (strings.HasSuffix(r.prefix, "/") && strings.HasPrefix(path, r.prefix))) {
			return r.perms, true
		}
	}
	return nil, false // default deny (R4)
}

func (g *Gateway) precheck(op string, perms []string) bool {
	o, ok := g.o.Bundle().Directory.Find(op)
	if !ok {
		return false
	}
	return g.o.Allow("operator", map[string]any{"operator": map[string]any{"id": o.ID, "roles": o.Roles, "status": o.Status},
		"required": perms, "lab_mode": g.o.Lab})
}

// assertion builds the role-free, request-bound assertion (§6.4).
func (g *Gateway) assertion(s *session, method, path string, body []byte) (string, error) {
	now := g.o.Now()
	a := proto.Assertion{OperatorID: s.Operator, SessionID: s.ID[:16], AuthTime: proto.FormatTime(s.AuthTime), RequestMethod: method,
		RequestPath: path, RequestBodyHash: proto.BodyHash(body), IssuedAt: proto.FormatTime(now), ExpiresAt: proto.FormatTime(now.Add(30 * time.Second)), Nonce: randHex(16)}
	sg, err := sig.Sign(g.o.AssertionKey, sig.GatewayAssertion, a)
	if err != nil {
		return "", err
	}
	return proto.EncodeAssertion(proto.SignedAssertion{Assertion: a, Signature: sg})
}

// api handles every /api/v2/* request.
func (g *Gateway) api(w http.ResponseWriter, r *http.Request) {
	s := g.current(r)
	if s == nil {
		httpx.Error(w, http.StatusUnauthorized, errors.New("not logged in or session expired"))
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, httpx.MaxBody))
	if err != nil {
		httpx.Error(w, http.StatusBadRequest, err)
		return
	}
	if r.Method != http.MethodGet {
		if !g.originAllowed(r.Header.Get("Origin")) {
			httpx.Error(w, http.StatusForbidden, errors.New("cross-origin request refused"))
			return
		}
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-CSRF-Token")), []byte(s.CSRF)) != 1 {
			httpx.Error(w, http.StatusForbidden, errors.New("missing or invalid CSRF token"))
			return
		}
	}
	perms, ok := requiredFor(r.Method, r.URL.Path, body)
	if !ok {
		httpx.Error(w, http.StatusForbidden, errors.New("no such route (default deny)"))
		return
	}
	if len(perms) > 0 && !g.precheck(s.Operator, perms) {
		httpx.Error(w, http.StatusForbidden, errors.New("not permitted for your roles"))
		return
	}
	target, path := g.o.Coordinator, strings.TrimPrefix(r.URL.RequestURI(), "/api")
	if r.URL.Path == "/api/v2/payment-test" {
		target, path = g.o.Payment, "/v2/pay"
	}
	as, err := g.assertion(s, r.Method, path, body)
	if err != nil {
		httpx.Error(w, http.StatusInternalServerError, err)
		return
	}
	client := g.o.Client
	if r.URL.Path == "/api/v2/events" {
		client = g.o.StreamClient
	}
	req, err := http.NewRequestWithContext(r.Context(), r.Method, target+path, bytes.NewReader(body))
	if err != nil {
		httpx.Error(w, http.StatusInternalServerError, err)
		return
	}
	req.Header.Set(proto.AssertionHeader, as)
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		httpx.Error(w, http.StatusBadGateway, errors.New("backend unavailable: "+err.Error()))
		return
	}
	defer resp.Body.Close()
	for _, h := range []string{"Content-Type", "Cache-Control"} {
		if v := resp.Header.Get(h); v != "" {
			w.Header().Set(h, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	if fl, ok := w.(http.Flusher); ok && strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		buf := make([]byte, 4096)
		for {
			n, err := resp.Body.Read(buf)
			if n > 0 {
				_, _ = w.Write(buf[:n])
				fl.Flush()
			}
			if err != nil {
				return
			}
		}
	}
	_, _ = io.Copy(w, resp.Body)
}

// originAllowed compares against the comma-separated GATEWAY_ORIGIN list.
func (g *Gateway) originAllowed(o string) bool {
	for _, a := range strings.Split(g.o.Origin, ",") {
		if o != "" && strings.TrimSpace(a) == o {
			return true
		}
	}
	return false
}

// ---------------- HTTP wiring ----------------

func securityHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		h.ServeHTTP(w, r)
	})
}

func (g *Gateway) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux.HandleFunc("POST /auth/login", g.login)
	mux.HandleFunc("POST /auth/logout", g.logout)
	mux.HandleFunc("GET /auth/session", func(w http.ResponseWriter, r *http.Request) {
		s := g.current(r)
		if s == nil {
			httpx.Error(w, http.StatusUnauthorized, errors.New("not logged in"))
			return
		}
		g.mu.Lock()
		defer g.mu.Unlock()
		httpx.JSON(w, http.StatusOK, g.sessionInfoLocked(s))
	})
	mux.HandleFunc("/api/", g.api)
	mux.HandleFunc("/", g.static)
	return securityHeaders(mux)
}

// static serves the built console (SPA fallback to index.html).
func (g *Gateway) static(w http.ResponseWriter, r *http.Request) {
	if g.o.ConsoleDir == "" {
		httpx.Error(w, http.StatusNotFound, errors.New("console not built (run npm run build in frontend/)"))
		return
	}
	p := filepath.Join(g.o.ConsoleDir, filepath.Clean("/"+r.URL.Path))
	if st, err := os.Stat(p); err != nil || st.IsDir() {
		p = filepath.Join(g.o.ConsoleDir, "index.html")
	}
	http.ServeFile(w, r, p)
}

// Sweep removes expired sessions.
func (g *Gateway) Sweep(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		now := g.o.Now()
		g.mu.Lock()
		for id, s := range g.sessions {
			if now.Sub(s.LastSeen) > IdleTimeout || now.Sub(s.AuthTime) > AbsoluteTimeout {
				delete(g.sessions, id)
			}
		}
		g.mu.Unlock()
	}
}
