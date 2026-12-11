package token

import (
	"crypto/ed25519"
	"testing"
	"time"

	"github.com/phoenixmesh/phoenixmesh/internal/sig"
)

func TestTokenChecks(t *testing.T) {
	pub, priv, _ := sig.NewKey()
	now := time.Now()
	mk := func(c Claims) string { s, _ := Sign(priv, "k1", c); return s }
	base := Claims{Audience: "ledger-service", IssuedAt: now.Unix(), NotBefore: now.Unix(), Expires: now.Add(time.Minute).Unix()}
	if _, err := Verify(mk(base), pub, "ledger-service", now, 30*time.Second); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(mk(base), pub, "other", now, 30*time.Second); err == nil {
		t.Fatal("wrong audience accepted")
	}
	exp := base
	exp.Expires = now.Add(-31 * time.Second).Unix()
	if _, err := Verify(mk(exp), pub, "ledger-service", now, 30*time.Second); err == nil {
		t.Fatal("expired token accepted beyond skew")
	}
	inSkew := base
	inSkew.IssuedAt, inSkew.NotBefore = now.Add(20*time.Second).Unix(), now.Add(20*time.Second).Unix()
	if _, err := Verify(mk(inSkew), pub, "ledger-service", now, 30*time.Second); err != nil {
		t.Fatalf("±30 s skew must be tolerated: %v", err)
	}
	future := base
	future.IssuedAt = now.Add(time.Minute).Unix()
	if _, err := Verify(mk(future), pub, "ledger-service", now, 30*time.Second); err == nil {
		t.Fatal("future iat accepted")
	}
	other, _, _ := sig.NewKey()
	if _, err := Verify(mk(base), ed25519.PublicKey(other), "ledger-service", now, 30*time.Second); err == nil {
		t.Fatal("wrong key accepted")
	}
}
