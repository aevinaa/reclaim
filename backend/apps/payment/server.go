package payment

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/phoenixmesh/phoenixmesh/internal/httpx"
	"io"
	"net/http"
	"sync"
	"time"
)

type Server struct {
	IAM, Coordinator, Ledger string
	client                   *http.Client
	mu                       sync.Mutex
	token                    string
	expires                  int64
	source                   string
	tampered                 bool
}

func New(iam, coord, ledger string) *Server {
	return &Server{IAM: iam, Coordinator: coord, Ledger: ledger, client: &http.Client{Timeout: 4 * time.Second}}
}
func (s *Server) credential(ctx context.Context) (string, string, error) {
	s.mu.Lock()
	if s.token != "" && time.Now().Unix() < s.expires-1 {
		t, src := s.token, s.source
		s.mu.Unlock()
		return t, src, nil
	}
	tampered := s.tampered
	s.mu.Unlock()
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, s.IAM+"/token", nil)
	resp, err := s.client.Do(req)
	if err == nil && resp.StatusCode == 200 {
		var out struct {
			AccessToken string `json:"access_token"`
			ExpiresAt   int64  `json:"expires_at"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&out)
		resp.Body.Close()
		s.mu.Lock()
		s.token = out.AccessToken
		s.expires = out.ExpiresAt
		s.source = "NORMAL_IAM"
		s.mu.Unlock()
		return out.AccessToken, "NORMAL_IAM", nil
	}
	if resp != nil {
		resp.Body.Close()
	}
	body, _ := json.Marshal(map[string]any{"workload_id": "payment-api", "image_digest": map[bool]string{true: "sha256:TAMPERED", false: "sha256:demo-payment-v1"}[tampered], "config_hash": "sha256:payment-config-v1", "audience": "ledger-service", "permissions": []string{"ledger:write"}})
	req, _ = http.NewRequestWithContext(ctx, http.MethodPost, s.Coordinator+"/api/credentials", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err = s.client.Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return "", "", errors.New(string(b))
	}
	var out struct {
		Token     string `json:"token"`
		ExpiresAt int64  `json:"expires_at"`
	}
	if err = json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return "", "", err
	}
	s.mu.Lock()
	s.token = out.Token
	s.expires = out.ExpiresAt
	s.source = "RECOVERY_EPOCH"
	s.mu.Unlock()
	return out.Token, "RECOVERY_EPOCH", nil
}
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { httpx.JSON(w, 200, map[string]string{"status": "ok"}) })
	mux.HandleFunc("POST /api/pay", func(w http.ResponseWriter, r *http.Request) {
		tok, source, err := s.credential(r.Context())
		if err != nil {
			httpx.Error(w, 503, err)
			return
		}
		req, _ := http.NewRequestWithContext(r.Context(), http.MethodPost, s.Ledger+"/transactions", bytes.NewReader([]byte(`{"amount":42}`)))
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Content-Type", "application/json")
		resp, err := s.client.Do(req)
		if err != nil {
			httpx.Error(w, 502, err)
			return
		}
		defer resp.Body.Close()
		var out any
		if err = json.NewDecoder(resp.Body).Decode(&out); err != nil {
			httpx.Error(w, 502, err)
			return
		}
		httpx.JSON(w, resp.StatusCode, map[string]any{"identity_source": source, "ledger": out})
	})
	mux.HandleFunc("POST /admin/tamper", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.tampered = true
		s.token = ""
		s.mu.Unlock()
		httpx.JSON(w, 200, map[string]bool{"ok": true})
	})
	mux.HandleFunc("POST /admin/reset", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.tampered = false
		s.token = ""
		s.expires = 0
		s.mu.Unlock()
		httpx.JSON(w, 200, map[string]bool{"ok": true})
	})
	return httpx.CORS(mux)
}
func (s *Server) Run(ctx context.Context, addr string, security ...*httpx.Security) error {
	var transport *httpx.Security
	if len(security) > 0 {
		transport = security[0]
	}
	s.client = transport.Client(4 * time.Second)
	return httpx.Serve(ctx, addr, s.Handler(), transport)
}
