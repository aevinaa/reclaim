package peer

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/phoenixmesh/phoenixmesh/phoenix/capsule"
	phoenixcrypto "github.com/phoenixmesh/phoenixmesh/phoenix/crypto"
	"github.com/phoenixmesh/phoenixmesh/phoenix/domain"
)

// Demo seed for peer-2 (matches membership.Demo; demo-only key material).
const testPeer2Seed = "017E1LFgoFXPaBlBvJi7uJ324Orp_kIXJpD6z1395Ms"

func signVote(t *testing.T, url string, a domain.EpochAuthorization, hash string) (int, []byte) {
	t.Helper()
	return postPeer(t, url+"/internal/sign-vote", map[string]any{"authorization_hash": hash, "authorization": a})
}

// newWitnessedPeer starts peer-1 and has it witness the demo capsule.
func newWitnessedPeer(t *testing.T) (*Server, string, string) {
	t.Helper()
	p := New("peer-1", "http://unused", testPeer1Seed)
	ts := httptest.NewServer(p.Handler())
	t.Cleanup(ts.Close)
	w := witness(t, ts.URL, testCapsule())
	return p, ts.URL, w.CapsuleHash
}

// F2: every independent peer check must hold before a vote is signed.
func TestPeerRejectsAuthorizationsOutsideItsTrustedSnapshot(t *testing.T) {
	_, url, snapshot := newWitnessedPeer(t)

	// Control: an in-scope authorization over the witnessed capsule.
	good, goodHash := testAuthorization(snapshot, "GOOD0001")
	if status, body := signVote(t, url, good, goodHash); status != 200 {
		t.Fatalf("valid authorization refused: %d %s", status, body)
	}

	otherCapsule := testCapsule()
	otherCapsule.ConfigHash = "sha256:payment-config-v2"
	otherHash, _ := capsule.Hash(otherCapsule)
	// A capsule only another peer witnessed: peer-2 signs it, peer-1 never saw it.
	ts2 := httptest.NewServer(New("peer-2", "http://unused", testPeer2Seed).Handler())
	t.Cleanup(ts2.Close)
	if w := witness(t, ts2.URL, otherCapsule); w.CapsuleHash != otherHash {
		t.Fatal("peer-2 hash mismatch")
	}

	cases := []struct {
		name   string
		mutate func(*domain.EpochAuthorization)
		want   int
	}{
		{"resource outside capsule", func(a *domain.EpochAuthorization) { a.AuthorizedResources = []string{"iam-service"} }, http.StatusBadRequest},
		{"extra resource", func(a *domain.EpochAuthorization) { a.AuthorizedResources = []string{"ledger-service", "iam-service"} }, http.StatusBadRequest},
		{"foreign workload", func(a *domain.EpochAuthorization) { a.AuthorizedWorkloads = []string{"other-api"} }, http.StatusBadRequest},
		{"credential TTL above capsule", func(a *domain.EpochAuthorization) { a.MaximumCredentialTTL = 61 }, http.StatusBadRequest},
		{"snapshot never witnessed", func(a *domain.EpochAuthorization) {
			a.TrustSnapshotHash = phoenixcrypto.Hash([]byte("unknown capsule"))
		}, http.StatusConflict},
		{"snapshot witnessed only by another peer", func(a *domain.EpochAuthorization) { a.TrustSnapshotHash = otherHash }, http.StatusConflict},
		{"missing snapshot", func(a *domain.EpochAuthorization) { a.TrustSnapshotHash = "" }, http.StatusBadRequest},
		{"non-canonical snapshot", func(a *domain.EpochAuthorization) { a.TrustSnapshotHash = "capsule-1" }, http.StatusBadRequest},
		{"lifetime over 10 minutes", func(a *domain.EpochAuthorization) { a.ExpiresAt = a.CreatedAt.Add(10*time.Minute + time.Second) }, http.StatusBadRequest},
		{"expired", func(a *domain.EpochAuthorization) {
			a.CreatedAt, a.ExpiresAt = time.Now().Add(-2*time.Minute), time.Now().Add(-time.Second)
		}, http.StatusBadRequest},
		{"created in the future", func(a *domain.EpochAuthorization) { a.CreatedAt = time.Now().Add(time.Minute) }, http.StatusBadRequest},
		{"threshold 2", func(a *domain.EpochAuthorization) { a.Threshold = 2 }, http.StatusBadRequest},
		{"non-canonical epoch id", func(a *domain.EpochAuthorization) { a.EpochID = "epoch-1" }, http.StatusBadRequest},
		{"invalid issuer key", func(a *domain.EpochAuthorization) { a.EphemeralIssuerPublicKey = "x" }, http.StatusBadRequest},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a, _ := testAuthorization(snapshot, "CASE000"+string(rune('A'+i)))
			tc.mutate(&a)
			status, body := signVote(t, url, a, hashAuthorization(a))
			if status != tc.want {
				t.Fatalf("status %d %s, want %d", status, body, tc.want)
			}
		})
	}

	// Exactly 10 minutes is allowed.
	exact, _ := testAuthorization(snapshot, "EXACT001")
	exact.ExpiresAt = exact.CreatedAt.Add(10 * time.Minute)
	if status, body := signVote(t, url, exact, hashAuthorization(exact)); status != 200 {
		t.Fatalf("exactly 10-minute epoch refused: %d %s", status, body)
	}
	// A hash that does not match the authorization.
	if status, _ := signVote(t, url, good, phoenixcrypto.Hash([]byte("other"))); status != http.StatusBadRequest {
		t.Fatalf("mismatched authorization hash status %d", status)
	}
}

// F2: once a peer has voted for an epoch, it will not sign a different
// authorization under the same epoch identifier. Repeating the same request
// is idempotent.
func TestPeerBindsOneAuthorizationPerEpoch(t *testing.T) {
	p, url, snapshot := newWitnessedPeer(t)
	first, firstHash := testAuthorization(snapshot, "BIND0001")
	if status, body := signVote(t, url, first, firstHash); status != 200 {
		t.Fatalf("first vote: %d %s", status, body)
	}
	if status, body := signVote(t, url, first, firstHash); status != 200 {
		t.Fatalf("repeated identical request refused: %d %s", status, body)
	}
	// Same epoch, different content (a fresh issuer key, then a longer TTL
	// window): both refused.
	swapped, _ := testAuthorization(snapshot, "BIND0001")
	if status, _ := signVote(t, url, swapped, hashAuthorization(swapped)); status != http.StatusConflict {
		t.Fatalf("second authorization for the same epoch: status %d, want 409", status)
	}
	widened := first
	widened.ExpiresAt = widened.ExpiresAt.Add(time.Minute)
	if status, _ := signVote(t, url, widened, hashAuthorization(widened)); status != http.StatusConflict {
		t.Fatalf("widened authorization for the same epoch: status %d, want 409", status)
	}
	// The last signed vote is still for the first authorization.
	p.mu.Lock()
	last := p.lastVote
	p.mu.Unlock()
	var payload struct {
		AuthorizationHash string `json:"authorization_hash"`
	}
	if err := json.Unmarshal(last.Payload, &payload); err != nil || payload.AuthorizationHash != firstHash {
		t.Fatalf("a refused authorization was signed: %+v", payload)
	}
}

// F2: a peer witnesses only capsules inside the recovery policy, and it
// computes the capsule hash itself.
func TestPeerWitnessesOnlyPolicyCompliantCapsules(t *testing.T) {
	ts := httptest.NewServer(New("peer-1", "http://unused", testPeer1Seed).Handler())
	t.Cleanup(ts.Close)
	for name, mutate := range map[string]func(*domain.TrustCapsule){
		"escalated action":       func(c *domain.TrustCapsule) { c.AllowedActions = []string{"ledger:write", "iam:admin"} },
		"foreign resource":       func(c *domain.TrustCapsule) { c.AllowedResources = []string{"iam-service"} },
		"foreign workload":       func(c *domain.TrustCapsule) { c.WorkloadID = "other-api" },
		"emergency TTL too long": func(c *domain.TrustCapsule) { c.MaximumEmergencyTTL = 3600 },
		"missing image digest":   func(c *domain.TrustCapsule) { c.ImageDigest = "" },
	} {
		c := testCapsule()
		mutate(&c)
		if status, body := postPeer(t, ts.URL+"/internal/witness", map[string]any{"capsule": c}); status != http.StatusBadRequest {
			t.Fatalf("%s: status %d %s, want 400", name, status, body)
		}
	}
	// The reported hash is the peer's own; a coordinator-supplied hash field
	// is ignored by the canonical hash.
	c := testCapsule()
	c.Hash = phoenixcrypto.Hash([]byte("forged"))
	want, _ := capsule.Hash(testCapsule())
	if w := witness(t, ts.URL, c); w.CapsuleHash != want {
		t.Fatalf("peer reported %s, want its own computation %s", w.CapsuleHash, want)
	}
}
