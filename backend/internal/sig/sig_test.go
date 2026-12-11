package sig

import (
	"crypto"
	"crypto/ed25519"
	"testing"
)

// Every pair of signature domains must refuse each other's signatures (E8).
func TestDomainSeparationAllPairs(t *testing.T) {
	_, priv, _ := NewKey()
	body := map[string]any{"x": "same body"}
	ds := append(All(), Gossip("VOTE_CAST"), Gossip("HEARTBEAT"))
	for _, a := range ds {
		s, err := Sign(priv, a, body)
		if err != nil {
			t.Fatal(err)
		}
		for _, b := range ds {
			err := Verify(pubOf(priv), b, body, s)
			if a == b && err != nil {
				t.Fatalf("%s: own signature rejected: %v", a, err)
			}
			if a != b && err == nil {
				t.Fatalf("signature in %s accepted in %s", a, b)
			}
		}
	}
}

func TestTamperedBodyRejected(t *testing.T) {
	_, priv, _ := NewKey()
	s, _ := Sign(priv, PeerEpochVote, map[string]any{"a": 1})
	if Verify(pubOf(priv), PeerEpochVote, map[string]any{"a": 2}, s) == nil {
		t.Fatal("tampered body accepted")
	}
}

func pubOf(p interface{ Public() crypto.PublicKey }) ed25519.PublicKey {
	return p.Public().(ed25519.PublicKey)
}
