package quorum

import (
	"crypto/ed25519"
	phoenixcrypto "github.com/phoenixmesh/phoenixmesh/phoenix/crypto"
	"testing"
)

func voteSig(t *testing.T, priv ed25519.PrivateKey, h string) string {
	t.Helper()
	sig, err := phoenixcrypto.SignDomain(priv, phoenixcrypto.DomainEpochVote, h)
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

func TestIndependentQuorum(t *testing.T) {
	keys := map[string]ed25519.PublicKey{}
	privs := map[string]ed25519.PrivateKey{}
	for _, id := range []string{"p1", "p2", "p3"} {
		pub, priv := phoenixcrypto.DeterministicKey(id)
		keys[id] = pub
		privs[id] = priv
	}
	c := New(3, keys)
	h := phoenixcrypto.Hash([]byte("authorization"))
	for _, id := range []string{"p1", "p2"} {
		if err := c.Add(Vote{PeerID: id, AuthorizationHash: h, Signature: voteSig(t, privs[id], h)}, h); err != nil {
			t.Fatal(err)
		}
	}
	if c.Authorized() {
		t.Fatal("2-of-3 activated")
	}
	if err := c.Add(Vote{PeerID: "p2", AuthorizationHash: h, Signature: voteSig(t, privs["p2"], h)}, h); err == nil {
		t.Fatal("duplicate vote accepted")
	}
	if err := c.Add(Vote{PeerID: "unknown", AuthorizationHash: h}, h); err == nil {
		t.Fatal("unknown voter accepted")
	}
	if err := c.Add(Vote{PeerID: "p3", AuthorizationHash: h, Signature: voteSig(t, privs["p3"], h)}, h); err != nil {
		t.Fatal(err)
	}
	if !c.Authorized() {
		t.Fatal("3-of-3 did not activate")
	}
}

// The collector accepts only epoch-vote-domain signatures. A capsule-witness
// signature or an unprefixed signature over the very same hash is rejected
// and is not counted toward quorum.
func TestCollectorRejectsWitnessAndLegacySignatures(t *testing.T) {
	keys := map[string]ed25519.PublicKey{}
	privs := map[string]ed25519.PrivateKey{}
	for _, id := range []string{"p1", "p2", "p3"} {
		keys[id], privs[id] = phoenixcrypto.DeterministicKey(id)
	}
	_, outsider := phoenixcrypto.DeterministicKey("outsider")
	h := phoenixcrypto.Hash([]byte("authorization"))
	witness, err := phoenixcrypto.SignDomain(privs["p1"], phoenixcrypto.DomainCapsuleWitness, h)
	if err != nil {
		t.Fatal(err)
	}
	c := New(3, keys)
	for name, v := range map[string]Vote{
		"witness signature":     {PeerID: "p1", AuthorizationHash: h, Signature: witness},
		"legacy raw signature":  {PeerID: "p2", AuthorizationHash: h, Signature: phoenixcrypto.Sign(privs["p2"], []byte(h))},
		"other member's key":    {PeerID: "p3", AuthorizationHash: h, Signature: voteSig(t, privs["p1"], h)},
		"non-member's key":      {PeerID: "p3", AuthorizationHash: h, Signature: voteSig(t, outsider, h)},
		"vote for another hash": {PeerID: "p3", AuthorizationHash: h, Signature: voteSig(t, privs["p3"], phoenixcrypto.Hash([]byte("tampered")))},
	} {
		if err := c.Add(v, h); err == nil {
			t.Fatalf("%s accepted as a vote", name)
		}
	}
	if n := c.Count(); n != 0 {
		t.Fatalf("rejected signatures counted: %d", n)
	}
	// The same members can still cast proper votes afterwards.
	for _, id := range []string{"p1", "p2", "p3"} {
		if err := c.Add(Vote{PeerID: id, AuthorizationHash: h, Signature: voteSig(t, privs[id], h)}, h); err != nil {
			t.Fatalf("%s: %v", id, err)
		}
	}
	if !c.Authorized() {
		t.Fatal("valid 3-of-3 votes did not authorize")
	}
}
