package capsule

import (
	"github.com/phoenixmesh/phoenixmesh/phoenix/domain"
	"testing"
	"time"
)

func TestCanonicalHashIgnoresOrderAndWitnesses(t *testing.T) {
	base := domain.TrustCapsule{CapsuleID: "c1", Version: 1, CreatedAt: time.Unix(1, 0).UTC(), WorkloadID: "w", ImageDigest: "sha256:x", Dependencies: []string{"b", "a"}, AllowedActions: []string{"write", "read"}}
	a, err := Hash(base)
	if err != nil {
		t.Fatal(err)
	}
	base.Dependencies = []string{"a", "b"}
	base.AllowedActions = []string{"read", "write"}
	base.Witnesses = []domain.WitnessSignature{{PeerID: "p"}}
	base.Status = "KNOWN_GOOD"
	base.Hash = "bad"
	b, err := Hash(base)
	if err != nil {
		t.Fatal(err)
	}
	if a != b {
		t.Fatalf("canonical hashes differ: %s %s", a, b)
	}
}
func TestRequiredFields(t *testing.T) {
	if _, err := Hash(domain.TrustCapsule{}); err == nil {
		t.Fatal("expected validation error")
	}
}
