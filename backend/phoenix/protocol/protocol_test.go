package protocol

import (
	phoenixcrypto "github.com/phoenixmesh/phoenixmesh/phoenix/crypto"
	"testing"
	"time"
)

func TestSignedMessageAndReplay(t *testing.T) {
	pub, priv := phoenixcrypto.DeterministicKey("p1")
	now := time.Now()
	m, err := New("RECOVERY_VOTE", "p1", "i", "e", 1, map[string]string{"v": "yes"}, priv, now)
	if err != nil {
		t.Fatal(err)
	}
	g := NewReplayGuard(time.Minute)
	if err = g.Validate(m, pub, now); err != nil {
		t.Fatal(err)
	}
	if err = g.Validate(m, pub, now); err == nil {
		t.Fatal("replay accepted")
	}
}
func TestTamperAndStaleRejected(t *testing.T) {
	pub, priv := phoenixcrypto.DeterministicKey("p1")
	now := time.Now()
	m, _ := New("X", "p1", "", "", 1, map[string]int{"x": 1}, priv, now)
	m.Payload = []byte(`{"x":2}`)
	if err := NewReplayGuard(time.Minute).Validate(m, pub, now); err == nil {
		t.Fatal("payload tamper accepted")
	}
	m, _ = New("X", "p1", "", "", 2, nil, priv, now.Add(-2*time.Minute))
	if err := NewReplayGuard(time.Minute).Validate(m, pub, now); err == nil {
		t.Fatal("stale message accepted")
	}
}
