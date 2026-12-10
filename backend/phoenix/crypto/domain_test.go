package crypto

import (
	"bytes"
	"strings"
	"testing"
)

func testHash(label string) string { return Hash([]byte(label)) }

func TestDomainSignaturesVerifyOnlyInTheirOwnDomain(t *testing.T) {
	pub, priv := DeterministicKey("domain-test-signer")
	h := testHash("shared-hash")

	witness, err := SignDomain(priv, DomainCapsuleWitness, h)
	if err != nil {
		t.Fatal(err)
	}
	vote, err := SignDomain(priv, DomainEpochVote, h)
	if err != nil {
		t.Fatal(err)
	}
	// 1 and 2: each signature verifies in its own domain.
	if !VerifyDomain(pub, DomainCapsuleWitness, h, witness) {
		t.Fatal("valid capsule-witness signature rejected")
	}
	if !VerifyDomain(pub, DomainEpochVote, h, vote) {
		t.Fatal("valid epoch-vote signature rejected")
	}
	// 3 and 4: identical hash bytes, wrong purpose.
	if VerifyDomain(pub, DomainEpochVote, h, witness) {
		t.Fatal("capsule-witness signature accepted as an epoch vote")
	}
	if VerifyDomain(pub, DomainCapsuleWitness, h, vote) {
		t.Fatal("epoch-vote signature accepted as a capsule witness")
	}
}

func TestDomainVerificationRejectsLegacyTamperedAndUnknownKeys(t *testing.T) {
	pub, priv := DeterministicKey("domain-test-signer")
	otherPub, _ := DeterministicKey("domain-test-unregistered")
	h := testHash("authorization")
	vote, _ := SignDomain(priv, DomainEpochVote, h)

	// 5: an unprefixed (pre-domain-separation) signature verifies in no domain.
	legacy := Sign(priv, []byte(h))
	for _, d := range []SignatureDomain{DomainEpochVote, DomainCapsuleWitness} {
		if VerifyDomain(pub, d, h, legacy) {
			t.Fatalf("legacy unprefixed signature accepted in %s", d)
		}
	}
	// 6: a different (tampered) hash.
	if VerifyDomain(pub, DomainEpochVote, testHash("authorization-tampered"), vote) {
		t.Fatal("signature accepted for a tampered hash")
	}
	// 7: a key outside membership, and a missing key (nil from a map miss).
	if VerifyDomain(otherPub, DomainEpochVote, h, vote) {
		t.Fatal("signature accepted under an unregistered key")
	}
	if VerifyDomain(nil, DomainEpochVote, h, vote) {
		t.Fatal("signature accepted with no key")
	}
	// Corrupted signature bytes.
	if VerifyDomain(pub, DomainEpochVote, h, vote[:len(vote)-2]+"AA") {
		t.Fatal("corrupted signature accepted")
	}
}

func TestDomainMessageFormatIsCanonical(t *testing.T) {
	h := testHash("x")
	msg, err := DomainMessage(DomainEpochVote, h)
	if err != nil {
		t.Fatal(err)
	}
	if want := []byte("phoenixmesh/v1/epoch-vote\n" + h); !bytes.Equal(msg, want) {
		t.Fatalf("vote message %q, want %q", msg, want)
	}
	msg, _ = DomainMessage(DomainCapsuleWitness, h)
	if want := []byte("phoenixmesh/v1/capsule-witness\n" + h); !bytes.Equal(msg, want) {
		t.Fatalf("witness message %q, want %q", msg, want)
	}
	for _, bad := range []string{
		"",
		"authorization",
		strings.ToUpper(h),
		h + "\n",
		h[:63],
		h + "0",
		"phoenixmesh/v1/epoch-vote\n" + h,
	} {
		if _, err := DomainMessage(DomainEpochVote, bad); err == nil {
			t.Fatalf("non-canonical hash %q accepted", bad)
		}
	}
	if _, err := DomainMessage("phoenixmesh/v1/other", h); err == nil {
		t.Fatal("unknown domain accepted")
	}
	_, priv := DeterministicKey("domain-test-signer")
	if _, err := SignDomain(priv, DomainCapsuleWitness, "not-a-hash"); err == nil {
		t.Fatal("signed a non-canonical hash")
	}
}
