package gateway

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/phoenixmesh/phoenixmesh/internal/ea"
	"github.com/phoenixmesh/phoenixmesh/internal/proto"
	"github.com/phoenixmesh/phoenixmesh/internal/sig"
	"github.com/phoenixmesh/phoenixmesh/internal/testenv"
)

func setup(t *testing.T) (*Gateway, *httptest.Server, *[]http.Header, *testenv.Env) {
	env := testenv.New(t)
	v, err := ea.NewPasswordVerifier("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	for i := range env.Bundle.Directory.Operators {
		env.Bundle.Directory.Operators[i].Password = v
	}
	var seen []http.Header
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Header.Clone())
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	t.Cleanup(backend.Close)
	allow := func(_ string, in any) bool {
		m := in.(map[string]any)
		roles := m["operator"].(map[string]any)["roles"].([]string)
		for _, p := range m["required"].([]string) {
			if !ea.HasPermission(roles, p) {
				return false
			}
		}
		return true
	}
	g := New(Options{Bundle: env.Get, Allow: allow, AssertionKey: env.Assertion, Coordinator: backend.URL, Payment: backend.URL,
		Client: backend.Client(), StreamClient: backend.Client(), Origin: "https://127.0.0.1:8443"})
	return g, backend, &seen, env
}

func do(h http.Handler, method, path, body string, hdr map[string]string, cookie *http.Cookie) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	if cookie != nil {
		r.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func login(t *testing.T, h http.Handler, user string) (*http.Cookie, string) {
	w := do(h, "POST", "/auth/login", `{"username":"`+user+`","password":"correct horse battery"}`, nil, nil)
	if w.Code != 200 {
		t.Fatalf("login %s: %d %s", user, w.Code, w.Body)
	}
	var info map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &info)
	return w.Result().Cookies()[0], info["csrf_token"].(string)
}

func TestLoginSessionCSRFAndAssertion(t *testing.T) {
	g, _, seen, env := setup(t)
	h := g.Handler()
	if w := do(h, "GET", "/api/v2/state", "", nil, nil); w.Code != 401 {
		t.Fatalf("anonymous API access: %d", w.Code)
	}
	c, csrf := login(t, h, "bob")
	if c.Name != CookieName || !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode {
		t.Fatalf("cookie flags: %+v", c)
	}
	if w := do(h, "GET", "/api/v2/state", "", nil, c); w.Code != 200 {
		t.Fatalf("state: %d %s", w.Code, w.Body)
	}
	// The forwarded assertion is signed, bound to the request, and carries no roles.
	a, raw, err := proto.DecodeAssertion((*seen)[0].Get(proto.AssertionHeader))
	if err != nil || a.Assertion.OperatorID != "bob" || a.Assertion.RequestPath != "/v2/state" {
		t.Fatalf("assertion: %+v %v", a, err)
	}
	if err := sig.Verify(env.Assertion.Public().(ed25519.PublicKey), sig.GatewayAssertion, a.Assertion, a.Signature); err != nil {
		t.Fatalf("assertion signature: %v", err)
	}
	b, _ := json.Marshal(raw)
	for _, k := range []string{"roles", "permissions"} {
		if bytes.Contains(b, []byte(`"`+k+`"`)) {
			t.Fatalf("assertion carries %s", k)
		}
	}
	body := `{"action":"approve","parameters":{"incident_id":"x"}}`
	if w := do(h, "POST", "/api/v2/sign-requests", body, map[string]string{"Origin": "https://127.0.0.1:8443"}, c); w.Code != 403 {
		t.Fatalf("missing CSRF accepted: %d", w.Code)
	}
	if w := do(h, "POST", "/api/v2/sign-requests", body, map[string]string{"Origin": "https://evil.example", "X-CSRF-Token": csrf}, c); w.Code != 403 {
		t.Fatalf("cross-origin accepted: %d", w.Code)
	}
	if w := do(h, "POST", "/api/v2/sign-requests", body, map[string]string{"Origin": "https://127.0.0.1:8443", "X-CSRF-Token": csrf}, c); w.Code != 200 {
		t.Fatalf("valid request refused: %d %s", w.Code, w.Body)
	}
	// Default deny for unknown routes; permission pre-check (bob cannot declare).
	if w := do(h, "GET", "/api/v2/secret", "", nil, c); w.Code != 403 {
		t.Fatalf("unknown route: %d", w.Code)
	}
	decl := `{"action":"declare","parameters":{}}`
	if w := do(h, "POST", "/api/v2/sign-requests", decl, map[string]string{"Origin": "https://127.0.0.1:8443", "X-CSRF-Token": csrf}, c); w.Code != 403 {
		t.Fatalf("approver allowed to declare: %d", w.Code)
	}
	if w := do(h, "POST", "/auth/logout", "", nil, c); w.Code != 200 {
		t.Fatal("logout")
	}
	if w := do(h, "GET", "/api/v2/state", "", nil, c); w.Code != 401 {
		t.Fatal("session usable after logout")
	}
}

func TestLockout(t *testing.T) {
	g, _, _, _ := setup(t)
	h := g.Handler()
	for i := 0; i < MaxFailures; i++ {
		do(h, "POST", "/auth/login", `{"username":"alice","password":"wrong password!!"}`, nil, nil)
	}
	w := do(h, "POST", "/auth/login", `{"username":"alice","password":"correct horse battery"}`, nil, nil)
	if w.Code != http.StatusTooManyRequests {
		b, _ := io.ReadAll(w.Body)
		t.Fatalf("no lockout after %d failures: %d %s", MaxFailures, w.Code, b)
	}
}
