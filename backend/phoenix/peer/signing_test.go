package peer

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/phoenixmesh/phoenixmesh/phoenix/capsule"
	phoenixcrypto "github.com/phoenixmesh/phoenixmesh/phoenix/crypto"
	"github.com/phoenixmesh/phoenixmesh/phoenix/domain"
	"github.com/phoenixmesh/phoenixmesh/phoenix/membership"
)

// Demo seed for peer-1 (matches membership.Demo; demo-only key material).
const testPeer1Seed = "zjPGJV_-bBTE1wymZYSDdnxRmQu5p2Rtgv4VzWImvYQ"

func postPeer(t *testing.T, url string, v any) (int, []byte) {
	t.Helper()
	b, _ := json.Marshal(v)
	resp, err := http.Post(url, "application/json", bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out bytes.Buffer
	_, _ = out.ReadFrom(resp.Body)
	return resp.StatusCode, out.Bytes()
}

// testCapsule mirrors the coordinator's demo capsule and satisfies the
// recovery policy.
func testCapsule() domain.TrustCapsule {
	return domain.TrustCapsule{CapsuleID: "capsule-payment-v1", Version: 1, CreatedAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), Environment: "demo", WorkloadID: "payment-api", ServiceName: "payment-api", ContainerImage: "phoenixmesh/payment-api:demo", ImageDigest: "sha256:demo-payment-v1", ConfigHash: "sha256:payment-config-v1", Dependencies: []string{"normal-iam", "ledger-service"}, AllowedResources: []string{"ledger-service"}, AllowedActions: []string{"ledger:write", "ledger:read"}, NormalIdentity: "spiffe://phoenix.local/normal/payment-api", RecoveryIdentity: "spiffe://phoenix.local/recovery/{epoch}/payment-api", PolicyBundleHash: phoenixcrypto.Hash([]byte("phoenix-demo-policy-v1")), RecoveryPriority: 1, MaximumEmergencyTTL: 60}
}

type witnessReply struct {
	PeerID      string `json:"peer_id"`
	CapsuleHash string `json:"capsule_hash"`
	Signature   string `json:"signature"`
}

func witness(t *testing.T, url string, c domain.TrustCapsule) witnessReply {
	t.Helper()
	status, body := postPeer(t, url+"/internal/witness", map[string]any{"capsule": c})
	if status != 200 {
		t.Fatalf("witness: %d %s", status, body)
	}
	var w witnessReply
	if err := json.Unmarshal(body, &w); err != nil {
		t.Fatal(err)
	}
	return w
}

// testAuthorization is a canonical authorization over snapshot for epoch
// "PHX-"+suffix / incident "INC-"+suffix (suffix: 8 characters).
func testAuthorization(snapshot, suffix string) (domain.EpochAuthorization, string) {
	now := time.Now().UTC()
	pub, _, _ := phoenixcrypto.NewKey()
	a := domain.EpochAuthorization{EpochID: "PHX-" + suffix, IncidentID: "INC-" + suffix, CreatedAt: now.Add(-time.Second), ExpiresAt: now.Add(time.Minute), Threshold: 3, AuthorizedWorkloads: []string{"payment-api"}, AuthorizedResources: []string{"ledger-service"}, MaximumCredentialTTL: 60, TrustSnapshotHash: snapshot, EphemeralIssuerPublicKey: phoenixcrypto.EncodePublic(pub)}
	return a, hashAuthorization(a)
}

func hashAuthorization(a domain.EpochAuthorization) string {
	b, _ := json.Marshal(a)
	return phoenixcrypto.Hash(b)
}

func TestPeerSignaturesAreDomainSeparated(t *testing.T) {
	_, keys := membership.Demo()
	pub := keys["peer-1"]
	ts := httptest.NewServer(New("peer-1", "http://unused", testPeer1Seed).Handler())
	defer ts.Close()

	// Capsule witness endpoint: the peer hashes the capsule itself and signs
	// in the witness domain only.
	c := testCapsule()
	capsuleHash, _ := capsule.Hash(c)
	w := witness(t, ts.URL, c)
	if w.CapsuleHash != capsuleHash {
		t.Fatalf("peer reported hash %s, want %s", w.CapsuleHash, capsuleHash)
	}
	if !phoenixcrypto.VerifyDomain(pub, phoenixcrypto.DomainCapsuleWitness, capsuleHash, w.Signature) {
		t.Fatal("witness endpoint signature does not verify as a capsule witness")
	}
	if phoenixcrypto.VerifyDomain(pub, phoenixcrypto.DomainEpochVote, capsuleHash, w.Signature) {
		t.Fatal("witness endpoint signature verifies as an epoch vote")
	}
	if phoenixcrypto.Verify(pub, []byte(capsuleHash), w.Signature) {
		t.Fatal("witness endpoint still produces an unprefixed signature")
	}

	// Sign-vote endpoint: vote domain only.
	authorization, authHash := testAuthorization(capsuleHash, "TEST0001")
	status, body := postPeer(t, ts.URL+"/internal/sign-vote", map[string]any{"authorization_hash": authHash, "authorization": authorization})
	if status != 200 {
		t.Fatalf("sign-vote: %d %s", status, body)
	}
	var msg domain.SignedMessage
	if err := json.Unmarshal(body, &msg); err != nil {
		t.Fatal(err)
	}
	var vote struct {
		AuthorizationHash string `json:"authorization_hash"`
		VoteSignature     string `json:"vote_signature"`
	}
	if err := json.Unmarshal(msg.Payload, &vote); err != nil {
		t.Fatal(err)
	}
	if vote.AuthorizationHash != authHash || !phoenixcrypto.VerifyDomain(pub, phoenixcrypto.DomainEpochVote, authHash, vote.VoteSignature) {
		t.Fatal("sign-vote signature does not verify as an epoch vote")
	}
	if phoenixcrypto.VerifyDomain(pub, phoenixcrypto.DomainCapsuleWitness, authHash, vote.VoteSignature) {
		t.Fatal("sign-vote signature verifies as a capsule witness")
	}
	if phoenixcrypto.Verify(pub, []byte(authHash), vote.VoteSignature) {
		t.Fatal("sign-vote still produces an unprefixed signature")
	}
}

// The F1 attack: get a recovery vote out of the witness endpoint, which does
// none of sign-vote's checks. The endpoint no longer accepts a bare hash at
// all, and a capsule witness signature never verifies as a vote.
func TestWitnessEndpointCannotMintRecoveryVotes(t *testing.T) {
	_, keys := membership.Demo()
	ts := httptest.NewServer(New("peer-1", "http://unused", testPeer1Seed).Handler())
	defer ts.Close()
	capsuleHash, _ := capsule.Hash(testCapsule())
	_, authHash := testAuthorization(capsuleHash, "TEST0002")
	for _, bad := range []any{
		map[string]string{"capsule_hash": authHash},
		map[string]string{"capsule_hash": "phoenixmesh/v1/epoch-vote\n" + authHash},
		map[string]any{"capsule": domain.TrustCapsule{}},
	} {
		if status, _ := postPeer(t, ts.URL+"/internal/witness", bad); status != http.StatusBadRequest {
			t.Fatalf("witness of %v returned %d, want 400", bad, status)
		}
	}
	w := witness(t, ts.URL, testCapsule())
	if phoenixcrypto.VerifyDomain(keys["peer-1"], phoenixcrypto.DomainEpochVote, w.CapsuleHash, w.Signature) {
		t.Fatal("capsule witness signature verifies as a recovery vote")
	}
	if phoenixcrypto.VerifyDomain(keys["peer-1"], phoenixcrypto.DomainEpochVote, authHash, w.Signature) {
		t.Fatal("capsule witness signature verifies as a vote for the authorization")
	}
}
