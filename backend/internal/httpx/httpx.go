// Package httpx provides mTLS HTTP servers with per-route caller-identity rules
// and default deny (ARCHITECTURE_V2 §6.1 R4, §16), and mTLS clients.
package httpx

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/phoenixmesh/phoenixmesh/internal/pki"
)

const MaxBody = 1 << 20

type ctxKey int

const callerKey ctxKey = 1

// Caller returns the verified mTLS identity of the request.
func Caller(r *http.Request) string { s, _ := r.Context().Value(callerKey).(string); return s }

// Router maps routes to handlers with an explicit allow-list of caller identities.
type Router struct {
	mux     *http.ServeMux
	limiter *Limiter
	routes  map[string][]string
	OnDeny  func(caller, route, reason string)
}

func NewRouter() *Router {
	r := &Router{mux: http.NewServeMux(), limiter: NewLimiter(50, 100), routes: map[string][]string{}}
	r.mux.HandleFunc("/", func(w http.ResponseWriter, req *http.Request) {
		r.deny(w, Caller(req), req.Method+" "+req.URL.Path, "no such route (default deny)")
	})
	return r
}

func (r *Router) deny(w http.ResponseWriter, caller, route, reason string) {
	if r.OnDeny != nil {
		r.OnDeny(caller, route, reason)
	}
	Error(w, http.StatusForbidden, errors.New("forbidden"))
}

// Handle registers pattern (Go 1.22 syntax, e.g. "POST /v2/vote") for the listed identities.
// An identity ending in '*' matches by prefix (e.g. "peer-*").
func (r *Router) Handle(pattern string, allowed []string, h http.HandlerFunc) {
	r.routes[pattern] = append([]string(nil), allowed...)
	r.mux.HandleFunc(pattern, func(w http.ResponseWriter, req *http.Request) {
		caller := Caller(req)
		if !matches(allowed, caller) {
			r.deny(w, caller, pattern, "identity not allowed on this route")
			return
		}
		if !r.limiter.Allow(caller) {
			Error(w, http.StatusTooManyRequests, errors.New("rate limit exceeded"))
			return
		}
		req.Body = http.MaxBytesReader(w, req.Body, MaxBody)
		h(w, req)
	})
}

// Routes returns every registered pattern with its allowed identities (for the
// route-by-identity tests, checklist C3).
func (r *Router) Routes() map[string][]string {
	out := make(map[string][]string, len(r.routes))
	for k, v := range r.routes {
		out[k] = append([]string(nil), v...)
	}
	return out
}

func matches(allowed []string, caller string) bool {
	if caller == "" {
		return false
	}
	for _, a := range allowed {
		if a == caller || (strings.HasSuffix(a, "*") && strings.HasPrefix(caller, strings.TrimSuffix(a, "*"))) {
			return true
		}
	}
	return false
}

// ServeHTTP authenticates the TLS client identity, then dispatches.
func (r *Router) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	id, _, err := pki.PeerIdentity(req.TLS)
	if err != nil {
		Error(w, http.StatusUnauthorized, errors.New("client certificate required"))
		return
	}
	r.mux.ServeHTTP(w, req.WithContext(context.WithValue(req.Context(), callerKey, id)))
}

// Serve runs an mTLS server until ctx ends. There is no plaintext listener.
func Serve(ctx context.Context, addr string, m *pki.Material, h http.Handler) error {
	srv := &http.Server{Addr: addr, Handler: h, TLSConfig: m.ServerConfig(), ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, ErrorLog: nil}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	slog.Info("mTLS listener started", "addr", addr, "identity", m.Identity)
	err = srv.ServeTLS(ln, "", "")
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// Client returns an mTLS client presenting m's certificate.
func Client(m *pki.Material, timeout time.Duration) *http.Client {
	tr := &http.Transport{TLSClientConfig: m.ClientConfig(), MaxIdleConnsPerHost: 8, IdleConnTimeout: 30 * time.Second,
		DialContext: (&net.Dialer{Timeout: 2 * time.Second}).DialContext, ForceAttemptHTTP2: true}
	return &http.Client{Transport: tr, Timeout: timeout}
}

// StatusError carries a non-2xx response.
type StatusError struct {
	Code    int
	Message string
}

func (e *StatusError) Error() string { return fmt.Sprintf("HTTP %d: %s", e.Code, e.Message) }

// Do sends JSON (if in != nil) and decodes a JSON response into out (if non-nil).
func Do(ctx context.Context, c *http.Client, method, url string, in, out any, headers map[string]string) error {
	var rd io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, rd)
	if err != nil {
		return err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 300 {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(data, &e)
		if e.Error == "" {
			e.Error = strings.TrimSpace(string(data))
		}
		return &StatusError{Code: resp.StatusCode, Message: e.Error}
	}
	if out != nil && len(data) > 0 {
		return json.Unmarshal(data, out)
	}
	return nil
}

func JSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func Error(w http.ResponseWriter, code int, err error) {
	JSON(w, code, map[string]string{"error": err.Error()})
}

// Decode strictly decodes a JSON request body.
func Decode(r *http.Request, v any) error {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("invalid request body: %w", err)
	}
	return nil
}

// Limiter is a per-key token bucket.
type Limiter struct {
	mu    sync.Mutex
	rate  float64
	burst float64
	b     map[string]*bucket
}

type bucket struct {
	tokens float64
	last   time.Time
}

func NewLimiter(ratePerSec, burst float64) *Limiter {
	return &Limiter{rate: ratePerSec, burst: burst, b: map[string]*bucket{}}
}

func (l *Limiter) Allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	bk, ok := l.b[key]
	if !ok {
		bk = &bucket{tokens: l.burst, last: now}
		l.b[key] = bk
	}
	bk.tokens += now.Sub(bk.last).Seconds() * l.rate
	if bk.tokens > l.burst {
		bk.tokens = l.burst
	}
	bk.last = now
	if bk.tokens < 1 {
		return false
	}
	bk.tokens--
	return true
}

// CallerContextKey lets tests construct requests with a verified caller identity.
var CallerContextKey any = callerKey
