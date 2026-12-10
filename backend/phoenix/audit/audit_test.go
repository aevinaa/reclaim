package audit

import (
	phoenixcrypto "github.com/phoenixmesh/phoenixmesh/phoenix/crypto"
	"testing"
)

func TestAuditChainTampering(t *testing.T) {
	pub, priv := phoenixcrypto.DeterministicKey("audit")
	c := New(priv)
	c.Append("ONE", "a", "", "", map[string]any{"x": 1})
	c.Append("TWO", "b", "", "", map[string]any{"x": 2})
	events := c.Events()
	if err := Verify(events, pub); err != nil {
		t.Fatal(err)
	}
	events[0].Payload["x"] = 999
	if err := Verify(events, pub); err == nil {
		t.Fatal("tampering undetected")
	}
}
