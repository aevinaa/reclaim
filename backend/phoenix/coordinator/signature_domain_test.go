package coordinator

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/phoenixmesh/phoenixmesh/apps/ledger"
	phoenixcrypto "github.com/phoenixmesh/phoenixmesh/phoenix/crypto"
	"github.com/phoenixmesh/phoenixmesh/phoenix/quorum"
)

// witnessFromPeer has a real peer witness the coordinator's capsule through
// its /internal/witness endpoint. The peer computes the hash itself.
func witnessFromPeer(t *testing.T, s *State, id string) string {
	t.Helper()
	s.mu.RLock()
	c := s.capsule
	s.mu.RUnlock()
	status, body := postJSON(t, s.cfg.PeerURLs[id]+"/internal/witness", map[string]any{"capsule": c})
	if status != 200 {
		t.Fatalf("witness %s: %d %s", id, status, body)
	}
	var out struct {
		PeerID      string `json:"peer_id"`
		CapsuleHash string `json:"capsule_hash"`
		Signature   string `json:"signature"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatal(err)
	}
	if out.CapsuleHash != c.Hash {
		t.Fatalf("peer computed capsule hash %s, coordinator has %s", out.CapsuleHash, c.Hash)
	}
	return out.Signature
}

// witnessDomainSignature is a capsule-witness-domain signature over an
// arbitrary hash with a peer's demo key. The witness endpoint no longer signs
// hashes it did not compute, so this models a witness signature that already
// exists for some hash, to show it can never stand in for a vote.
func witnessDomainSignature(t *testing.T, id, hash string) string {
	t.Helper()
	priv, _ := phoenixcrypto.PrivateFromSeed(testSeeds[id])
	sig, err := phoenixcrypto.SignDomain(priv, phoenixcrypto.DomainCapsuleWitness, hash)
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

// Coordinator witness collection accepts only witness-domain signatures by
// the registered key for that peer.
func TestCoordinatorWitnessVerificationIsDomainSeparated(t *testing.T) {
	f := newVoteFixture(t)
	h := f.s.capsule.Hash
	priv1, _ := phoenixcrypto.PrivateFromSeed(testSeeds["peer-1"])
	priv2, _ := phoenixcrypto.PrivateFromSeed(testSeeds["peer-2"])

	if !f.s.witnessSignatureValid("peer-1", h, witnessFromPeer(t, f.s, "peer-1")) {
		t.Fatal("real peer capsule witness rejected")
	}
	vote, err := phoenixcrypto.SignDomain(priv1, phoenixcrypto.DomainEpochVote, h)
	if err != nil {
		t.Fatal(err)
	}
	otherMember, _ := phoenixcrypto.SignDomain(priv2, phoenixcrypto.DomainCapsuleWitness, h)
	tampered, _ := phoenixcrypto.SignDomain(priv1, phoenixcrypto.DomainCapsuleWitness, phoenixcrypto.Hash([]byte("other capsule")))
	for name, tc := range map[string]struct{ id, sig string }{
		"vote-domain signature": {"peer-1", vote},
		"legacy raw signature":  {"peer-1", phoenixcrypto.Sign(priv1, []byte(h))},
		"another member's key":  {"peer-1", otherMember},
		"other capsule hash":    {"peer-1", tampered},
		"unregistered peer":     {"peer-6", witnessFromPeer(t, f.s, "peer-1")},
	} {
		if f.s.witnessSignatureValid(tc.id, h, tc.sig) {
			t.Fatalf("%s accepted as a capsule witness", name)
		}
	}
}

// End to end: an authorization carrying capsule-witness signatures for the
// exact authorization hash is refused by the coordinator's collector and by
// the independent ledger, and the peers' witness endpoint will not even
// produce such a signature. The same flow with genuine votes still succeeds.
func TestWitnessSignaturesCannotAuthorizeRecovery(t *testing.T) {
	f := newVoteFixture(t)
	f.s.mu.RLock()
	authHash := f.s.authorizationHash
	f.s.mu.RUnlock()

	// Peer boundary: the witness endpoint refuses to sign a bare hash.
	for _, id := range []string{"peer-1", "peer-2", "peer-3"} {
		if status, _ := postJSON(t, f.s.cfg.PeerURLs[id]+"/internal/witness", map[string]string{"capsule_hash": authHash}); status != http.StatusBadRequest {
			t.Fatalf("%s witness endpoint accepted a bare hash: %d", id, status)
		}
	}
	// Collector boundary.
	c := quorum.New(3, f.s.memberKeys)
	for _, id := range []string{"peer-1", "peer-2", "peer-3"} {
		if err := c.Add(quorum.Vote{PeerID: id, AuthorizationHash: authHash, Signature: witnessDomainSignature(t, id, authHash)}, authHash); err == nil {
			t.Fatalf("witness signature from %s accepted as a vote", id)
		}
	}

	// Genuine five-peer flow: three real votes activate and the ledger accepts.
	f.mustVote(t, "peer-1", "peer-2", "peer-3")
	status, body := postJSON(t, f.coord.URL+"/api/credentials", validCredentialRequest)
	if status != 200 {
		t.Fatalf("credential: %d %s", status, body)
	}
	var cred struct{ Token string }
	if err := json.Unmarshal(body, &cred); err != nil {
		t.Fatal(err)
	}
	led := httptest.NewServer(ledger.New(f.coord.URL, "").Handler())
	t.Cleanup(led.Close)
	pay := func() int {
		req, _ := http.NewRequest(http.MethodPost, led.URL+"/transactions", bytes.NewReader([]byte(`{"amount":42}`)))
		req.Header.Set("Authorization", "Bearer "+cred.Token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if got := pay(); got != http.StatusCreated {
		t.Fatalf("ledger rejected genuinely authorized credential: %d", got)
	}

	// Ledger boundary: swap the published signatures for witness signatures
	// over the same authorization hash. Everything else is unchanged.
	witnesses := map[string]string{}
	for _, id := range []string{"peer-1", "peer-2", "peer-3"} {
		witnesses[id] = witnessDomainSignature(t, id, authHash)
	}
	f.s.mu.Lock()
	genuine := f.s.epoch.AuthorizationSignatures
	f.s.epoch.AuthorizationSignatures = witnesses
	f.s.mu.Unlock()
	if got := pay(); got == http.StatusCreated {
		t.Fatal("ledger accepted witness signatures in place of recovery votes")
	}
	f.s.mu.Lock()
	f.s.epoch.AuthorizationSignatures = genuine
	f.s.mu.Unlock()
	if got := pay(); got != http.StatusCreated {
		t.Fatalf("ledger rejected restored genuine votes: %d", got)
	}
}
