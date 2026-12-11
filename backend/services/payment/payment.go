// Package payment is payment-api, the protected workload (ARCHITECTURE_V2 §2, §9.4).
// For the console's payment test it performs ONE real ledger transaction with the
// credential it legitimately holds: a normal-IAM token, or — when the ledger refuses
// the normal issuer — a certificate-bound recovery credential from the coordinator.
package payment

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/phoenixmesh/phoenixmesh/internal/assertion"
	"github.com/phoenixmesh/phoenixmesh/internal/httpx"
	"github.com/phoenixmesh/phoenixmesh/internal/svc"
)

type Service struct {
	base     *svc.Base
	ver      *assertion.Verifier
	mu       sync.Mutex
	normal   string
	normalAt time.Time
	tampered bool // lab-only input: report a tampered image digest
	excess   bool // lab-only input: request iam:admin in the next credential request
	evidence Evidence
}

type Evidence struct {
	ImageDigest string `json:"image_digest"`
	ConfigHash  string `json:"config_hash"`
}

func fileDigest(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

// ComputeEvidence hashes the running executable and the workload config file.
// These are CLAIMED digests matched against EA provenance, not hardware attestation.
func ComputeEvidence(configPath string) (Evidence, error) {
	exe, err := os.Executable()
	if err != nil {
		return Evidence{}, err
	}
	img, err := fileDigest(exe)
	if err != nil {
		return Evidence{}, err
	}
	cfg, err := fileDigest(configPath)
	if err != nil {
		return Evidence{}, fmt.Errorf("workload config: %w", err)
	}
	return Evidence{ImageDigest: img, ConfigHash: cfg}, nil
}

func Run(ctx context.Context) error {
	base, err := svc.Start(ctx, true)
	if err != nil {
		return err
	}
	ev, err := ComputeEvidence(os.Getenv("RECLAIM_WORKLOAD_CONFIG"))
	if err != nil {
		return err
	}
	s := &Service{base: base, ver: assertion.NewVerifier(), evidence: ev}
	return httpx.Serve(ctx, base.Env.Listen, base.TLS, s.Router())
}

func (s *Service) addr(id string) string { a, _ := s.base.Env.Addr(id); return a }

func (s *Service) normalToken(ctx context.Context) (string, error) {
	s.mu.Lock()
	if s.normal != "" && time.Since(s.normalAt) < 4*time.Minute {
		t := s.normal
		s.mu.Unlock()
		return t, nil
	}
	s.mu.Unlock()
	var out struct {
		Token string `json:"token"`
	}
	if err := httpx.Do(ctx, s.base.Client, http.MethodPost, s.addr("normal-iam")+"/v2/token", map[string]any{"permissions": []string{"ledger:write"}}, &out, nil); err != nil {
		return "", err
	}
	s.mu.Lock()
	s.normal, s.normalAt = out.Token, time.Now()
	s.mu.Unlock()
	return out.Token, nil
}

func (s *Service) recoveryToken(ctx context.Context) (string, error) {
	s.mu.Lock()
	ev := s.evidence
	perms := []string{"ledger:write"}
	if s.tampered {
		ev.ImageDigest = "sha256:" + strings.Repeat("0", 56) + "7a3fe5ed" // simulated tampered binary (lab input)
	}
	if s.excess {
		perms = append(perms, "iam:admin")
	}
	s.mu.Unlock()
	var out struct {
		Token string `json:"token"`
	}
	err := httpx.Do(ctx, s.base.Client, http.MethodPost, s.addr("coordinator")+"/v2/credentials", map[string]any{"permissions": perms, "evidence": ev}, &out, nil)
	return out.Token, err
}

func idemKey() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return "pay-" + hex.EncodeToString(b)
}

// Attempt is one ledger submission, reported to the console exactly as the ledger answered.
type Attempt struct {
	Credential string `json:"credential"`
	Status     int    `json:"ledger_status"`
	Result     any    `json:"ledger_result,omitempty"`
	Error      string `json:"error,omitempty"`
}

func (s *Service) submit(ctx context.Context, tok string, amount int64, memo string) Attempt {
	var out map[string]any
	err := httpx.Do(ctx, s.base.Client, http.MethodPost, s.addr("ledger-service")+"/v2/transactions",
		map[string]any{"action": "ledger:write", "resource": "ledger", "amount_cents": amount, "memo": memo}, &out,
		map[string]string{"Authorization": "Bearer " + tok, "Idempotency-Key": idemKey()})
	a := Attempt{Status: 201, Result: out}
	var se *httpx.StatusError
	if errors.As(err, &se) {
		a.Status, a.Error, a.Result = se.Code, se.Message, nil
	} else if err != nil {
		a.Status, a.Error, a.Result = 0, err.Error(), nil
	}
	return a
}

// Pay performs a real transaction: normal credential first; recovery credential if
// (and only if) the ledger refuses the normal issuer.
func (s *Service) Pay(ctx context.Context, amount int64, operator string) map[string]any {
	memo := "payment test by " + operator
	var attempts []Attempt
	tok, err := s.normalToken(ctx)
	if err != nil {
		attempts = append(attempts, Attempt{Credential: "normal", Error: "normal-iam unavailable: " + err.Error()})
	} else {
		a := s.submit(ctx, tok, amount, memo)
		a.Credential = "normal"
		attempts = append(attempts, a)
		if a.Status == 201 {
			return map[string]any{"committed": true, "credential": "normal", "attempts": attempts}
		}
	}
	rt, err := s.recoveryToken(ctx)
	if err != nil {
		attempts = append(attempts, Attempt{Credential: "recovery", Error: "recovery credential refused: " + err.Error()})
		return map[string]any{"committed": false, "attempts": attempts}
	}
	a := s.submit(ctx, rt, amount, memo)
	a.Credential = "recovery"
	attempts = append(attempts, a)
	return map[string]any{"committed": a.Status == 201, "credential": "recovery", "attempts": attempts}
}

func (s *Service) Router() http.Handler {
	r := httpx.NewRouter()
	r.Handle("POST /v2/pay", []string{"gateway"}, func(w http.ResponseWriter, req *http.Request) {
		body, err := io.ReadAll(req.Body)
		if err != nil {
			httpx.Error(w, http.StatusBadRequest, err)
			return
		}
		b := s.base.EA.Get()
		op, err := s.ver.Verify(b, req, body, time.Now())
		if err != nil {
			httpx.Error(w, http.StatusForbidden, err)
			return
		}
		if !s.base.Policy.Allow(req.Context(), "operator", map[string]any{"operator": map[string]any{"id": op.ID, "roles": op.Roles, "status": op.Status},
			"required": []string{"payment:test"}, "lab_mode": s.base.Env.Lab}) {
			httpx.Error(w, http.StatusForbidden, errors.New("payment:test not permitted for "+op.ID))
			return
		}
		var in struct {
			Amount int64 `json:"amount_cents"`
		}
		if err := decode(body, &in); err != nil || in.Amount <= 0 {
			httpx.Error(w, http.StatusBadRequest, errors.New("amount_cents must be a positive integer"))
			return
		}
		httpx.JSON(w, http.StatusOK, s.Pay(req.Context(), in.Amount, op.ID))
	})
	r.Handle("POST /v2/lab/{action}", []string{"coordinator"}, func(w http.ResponseWriter, req *http.Request) {
		if !s.base.Env.Lab {
			http.NotFound(w, req)
			return
		}
		s.mu.Lock()
		switch req.PathValue("action") {
		case "tamper-workload":
			s.tampered = true
		case "excess-privilege":
			s.excess = true
		case "reset":
			s.tampered, s.excess = false, false
		default:
			s.mu.Unlock()
			httpx.Error(w, http.StatusBadRequest, errors.New("unknown lab action"))
			return
		}
		s.mu.Unlock()
		httpx.JSON(w, http.StatusOK, map[string]any{"action": req.PathValue("action"), "simulated": true})
	})
	r.Handle("GET /healthz", []string{"*"}, func(w http.ResponseWriter, req *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		httpx.JSON(w, http.StatusOK, map[string]any{"status": "ok", "evidence": s.evidence, "lab_tampered": s.tampered, "lab_excess_privilege": s.excess})
	})
	return r
}
