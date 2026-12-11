// Package assertion verifies gateway session assertions for services other than
// the coordinator (payment-api's /v2/pay). Checks are those of ARCHITECTURE_V2
// §6.4: gateway mTLS identity, signature, ≤30 s lifetime, nonce, request binding,
// and the operator ACTIVE in this service's own EA directory. Roles are never read
// from the assertion (R6).
package assertion

import (
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/phoenixmesh/phoenixmesh/internal/ea"
	"github.com/phoenixmesh/phoenixmesh/internal/httpx"
	"github.com/phoenixmesh/phoenixmesh/internal/proto"
	"github.com/phoenixmesh/phoenixmesh/internal/sig"
)

// Verifier keeps an in-memory nonce cache (assertions live ≤ 30 s).
type Verifier struct {
	mu     sync.Mutex
	nonces map[string]time.Time
}

func NewVerifier() *Verifier { return &Verifier{nonces: map[string]time.Time{}} }

func (v *Verifier) Verify(b *ea.Bundle, r *http.Request, body []byte, now time.Time) (ea.Operator, error) {
	if httpx.Caller(r) != "gateway" {
		return ea.Operator{}, errors.New("only the gateway may call this route")
	}
	sa, _, err := proto.DecodeAssertion(r.Header.Get(proto.AssertionHeader))
	if err != nil {
		return ea.Operator{}, err
	}
	pub, err := sig.DecodePublic(b.Trust.GatewayAssertionKey)
	if err != nil {
		return ea.Operator{}, errors.New("gateway assertion key not configured")
	}
	a := sa.Assertion
	if err := sig.Verify(pub, sig.GatewayAssertion, a, sa.Signature); err != nil {
		return ea.Operator{}, fmt.Errorf("assertion signature: %w", err)
	}
	iat, e1 := proto.ParseTime(a.IssuedAt)
	exp, e2 := proto.ParseTime(a.ExpiresAt)
	if e1 != nil || e2 != nil || exp.Sub(iat) > 30*time.Second || !now.Before(exp) {
		return ea.Operator{}, errors.New("assertion expired or lifetime > 30 s")
	}
	if a.RequestMethod != r.Method || a.RequestPath != r.URL.RequestURI() || a.RequestBodyHash != proto.BodyHash(body) {
		return ea.Operator{}, errors.New("assertion is not bound to this request")
	}
	v.mu.Lock()
	for k, t := range v.nonces {
		if now.After(t) {
			delete(v.nonces, k)
		}
	}
	if _, seen := v.nonces[a.Nonce]; seen || len(a.Nonce) < 16 {
		v.mu.Unlock()
		return ea.Operator{}, errors.New("assertion nonce replayed")
	}
	v.nonces[a.Nonce] = exp
	v.mu.Unlock()
	o, ok := b.Directory.Find(a.OperatorID)
	if !ok || o.Status != ea.StatusActive {
		return ea.Operator{}, fmt.Errorf("operator %s is not ACTIVE in the EA directory", a.OperatorID)
	}
	return o, nil
}
