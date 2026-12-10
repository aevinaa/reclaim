package normaliam

import (
	"context"
	"crypto/ed25519"
	"errors"
	"github.com/phoenixmesh/phoenixmesh/internal/httpx"
	phoenixcrypto "github.com/phoenixmesh/phoenixmesh/phoenix/crypto"
	"github.com/phoenixmesh/phoenixmesh/phoenix/identity"
	"net/http"
	"sync/atomic"
	"time"
)

type Server struct {
	compromised atomic.Bool
	tokenTTL    time.Duration
	private     ed25519.PrivateKey
}

func New(ttl ...time.Duration) *Server {
	d := 15 * time.Second
	if len(ttl) > 0 {
		d = ttl[0]
	}
	_, priv := phoenixcrypto.DeterministicKey("normal-iam")
	return NewWithKey(priv, d)
}
func NewWithKey(private ed25519.PrivateKey, ttl time.Duration) *Server {
	return &Server{tokenTTL: ttl, private: private}
}
func (s *Server) Handler() http.Handler {
	priv := s.private
	pub := priv.Public().(ed25519.PublicKey)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		status := "HEALTHY"
		if s.compromised.Load() {
			status = "COMPROMISED"
		}
		httpx.JSON(w, 200, map[string]string{"status": status})
	})
	mux.HandleFunc("GET /jwks", func(w http.ResponseWriter, r *http.Request) {
		httpx.JSON(w, 200, map[string]string{"alg": "EdDSA", "kid": "normal-iam-1", "public_key": phoenixcrypto.EncodePublic(pub)})
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		if s.compromised.Load() {
			httpx.Error(w, 503, errors.New("primary IAM is untrusted"))
			return
		}
		now := time.Now()
		c := identity.Claims{Iss: "https://normal-iam.local", Sub: "spiffe://phoenix.local/normal/payment-api", Aud: "ledger-service", Iat: now.Unix(), Nbf: now.Add(-time.Second).Unix(), Exp: now.Add(s.tokenTTL).Unix(), JTI: phoenixcrypto.Nonce(), WorkloadID: "payment-api", Permissions: []string{"ledger:write"}, IssuerKeyID: "normal-iam-1"}
		tok, _ := identity.Issue(priv, c)
		httpx.JSON(w, 200, map[string]any{"access_token": tok, "expires_at": c.Exp})
	})
	mux.HandleFunc("POST /admin/compromise", func(w http.ResponseWriter, r *http.Request) {
		s.compromised.Store(true)
		httpx.JSON(w, 200, map[string]bool{"ok": true})
	})
	mux.HandleFunc("POST /admin/restore", func(w http.ResponseWriter, r *http.Request) {
		s.compromised.Store(false)
		httpx.JSON(w, 200, map[string]bool{"ok": true})
	})
	return httpx.CORS(mux)
}
func (s *Server) Run(ctx context.Context, addr string, security ...*httpx.Security) error {
	var transport *httpx.Security
	if len(security) > 0 {
		transport = security[0]
	}
	return httpx.Serve(ctx, addr, s.Handler(), transport)
}
