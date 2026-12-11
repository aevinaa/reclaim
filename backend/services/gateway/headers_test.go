package gateway

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// D5: CSP without inline script, frame-ancestors 'none', on every response; the
// built console contains no inline script for that CSP to break.
func TestSecurityHeaders(t *testing.T) {
	g, _, _, _ := setup(t)
	h := g.Handler()
	for _, path := range []string{"/", "/auth/session", "/api/v2/state", "/healthz"} {
		w := do(h, "GET", path, "", nil, nil)
		csp := w.Header().Get("Content-Security-Policy")
		if !strings.Contains(csp, "frame-ancestors 'none'") || !strings.Contains(csp, "script-src 'self'") || strings.Contains(csp, "unsafe-inline") || strings.Contains(csp, "unsafe-eval") {
			t.Fatalf("%s: CSP %q", path, csp)
		}
		if w.Header().Get("X-Frame-Options") != "DENY" || w.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Fatalf("%s: framing/sniffing headers missing", path)
		}
	}
	idx := filepath.Join("..", "..", "..", "frontend", "dist", "index.html")
	b, err := os.ReadFile(idx)
	if err != nil {
		t.Skip("console not built (npm run build)")
	}
	for _, m := range regexp.MustCompile(`(?is)<script[^>]*>(.*?)</script>`).FindAllStringSubmatch(string(b), -1) {
		if strings.TrimSpace(m[1]) != "" {
			t.Fatalf("inline script in the built console: %.80q", m[1])
		}
	}
	if regexp.MustCompile(`(?i)\son[a-z]+\s*=`).Match(b) {
		t.Fatal("inline event handler in the built console")
	}
}
