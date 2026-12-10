package recovery

import (
	"github.com/phoenixmesh/phoenixmesh/phoenix/domain"
	"testing"
	"time"
)

func TestStateMachine(t *testing.T) {
	now := time.Now()
	e := domain.RecoveryEpoch{Status: domain.EpochProposed, ExpiresAt: now.Add(time.Minute), RevocationState: "NONE"}
	for _, s := range []domain.EpochStatus{domain.EpochVoting, domain.EpochAuthorized, domain.EpochActive, domain.EpochRevoking, domain.EpochRevoked} {
		if err := Transition(&e, s, now); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
	if err := Transition(&e, domain.EpochActive, now); err == nil {
		t.Fatal("revoked epoch reactivated")
	}
}
func TestExpiry(t *testing.T) {
	now := time.Now()
	e := domain.RecoveryEpoch{Status: domain.EpochActive, ExpiresAt: now.Add(-time.Second), RevocationState: "NONE"}
	if Usable(&e, now) {
		t.Fatal("expired epoch usable")
	}
}

// fixedExpiry is a deterministic boundary shared by the expiry tests.
var fixedExpiry = time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)

func TestUsableImmediatelyBeforeExpiry(t *testing.T) {
	e := domain.RecoveryEpoch{Status: domain.EpochActive, ExpiresAt: fixedExpiry, RevocationState: RevocationNone}
	if !Usable(&e, fixedExpiry.Add(-time.Nanosecond)) {
		t.Fatal("epoch must be usable one nanosecond before expiry")
	}
	e.Status = domain.EpochDegraded
	if !Usable(&e, fixedExpiry.Add(-time.Nanosecond)) {
		t.Fatal("degraded epoch must be usable one nanosecond before expiry")
	}
}

func TestUnusableExactlyAtExpiry(t *testing.T) {
	e := domain.RecoveryEpoch{Status: domain.EpochActive, ExpiresAt: fixedExpiry, RevocationState: RevocationNone}
	if Usable(&e, fixedExpiry) {
		t.Fatal("epoch usable exactly at expiry")
	}
	if !Expired(&e, fixedExpiry) || Expired(&e, fixedExpiry.Add(-time.Nanosecond)) {
		t.Fatal("expiry boundary must be inclusive at ExpiresAt")
	}
}

func TestTransitionRejectedExactlyAtExpiry(t *testing.T) {
	before := fixedExpiry.Add(-time.Nanosecond)
	e := domain.RecoveryEpoch{Status: domain.EpochVoting, ExpiresAt: fixedExpiry, RevocationState: RevocationNone}
	if err := Transition(&e, domain.EpochAuthorized, fixedExpiry); err == nil {
		t.Fatal("VOTING -> AUTHORIZED accepted exactly at expiry")
	}
	if e.Status != domain.EpochVoting {
		t.Fatalf("refused transition changed status to %s", e.Status)
	}
	if err := Transition(&e, domain.EpochAuthorized, before); err != nil {
		t.Fatalf("transition before expiry refused: %v", err)
	}
	if err := Transition(&e, domain.EpochActive, fixedExpiry); err == nil {
		t.Fatal("AUTHORIZED -> ACTIVE accepted exactly at expiry")
	}
	// Terminal and revocation transitions stay available after expiry.
	if err := Transition(&e, domain.EpochExpired, fixedExpiry); err != nil {
		t.Fatalf("expiry transition refused at expiry: %v", err)
	}
	r := domain.RecoveryEpoch{Status: domain.EpochActive, ExpiresAt: fixedExpiry, RevocationState: RevocationNone}
	if err := Transition(&r, domain.EpochRevoking, fixedExpiry); err != nil {
		t.Fatalf("revocation refused at expiry: %v", err)
	}
}

func TestZeroExpiryFailsClosed(t *testing.T) {
	e := domain.RecoveryEpoch{Status: domain.EpochVoting, RevocationState: RevocationNone}
	if err := Transition(&e, domain.EpochAuthorized, fixedExpiry); err == nil {
		t.Fatal("epoch without an expiry bound was authorized")
	}
	if AcceptingVotes(&e, fixedExpiry) == nil {
		t.Fatal("epoch without an expiry bound accepted votes")
	}
}

func TestRevokedEpochCannotGainAuthority(t *testing.T) {
	now := fixedExpiry.Add(-time.Minute)
	for _, tc := range []struct {
		from, to domain.EpochStatus
	}{
		{domain.EpochVoting, domain.EpochAuthorized},
		{domain.EpochAuthorized, domain.EpochActive},
		{domain.EpochDegraded, domain.EpochActive},
		{domain.EpochActive, domain.EpochDegraded},
	} {
		for _, state := range []string{"BURNED", "SIGNER_QUARANTINED", ""} {
			e := domain.RecoveryEpoch{Status: tc.from, ExpiresAt: fixedExpiry, RevocationState: state}
			if err := Transition(&e, tc.to, now); err == nil {
				t.Fatalf("%s -> %s accepted with revocation state %q", tc.from, tc.to, state)
			}
			if e.Status != tc.from {
				t.Fatalf("refused transition changed status to %s", e.Status)
			}
		}
	}
	e := domain.RecoveryEpoch{Status: domain.EpochActive, ExpiresAt: fixedExpiry, RevocationState: "BURNED"}
	if Usable(&e, now) {
		t.Fatal("burned epoch usable")
	}
	// A burned epoch can still be moved toward REVOKED.
	if err := Transition(&e, domain.EpochRevoking, now); err != nil {
		t.Fatalf("burned epoch could not be revoked: %v", err)
	}
}

func TestAcceptingVotes(t *testing.T) {
	now := fixedExpiry.Add(-time.Second)
	e := domain.RecoveryEpoch{Status: domain.EpochVoting, ExpiresAt: fixedExpiry, RevocationState: RevocationNone}
	if err := AcceptingVotes(&e, now); err != nil {
		t.Fatalf("open voting epoch refused: %v", err)
	}
	if AcceptingVotes(&e, fixedExpiry) == nil {
		t.Fatal("votes accepted exactly at expiry")
	}
	burned := e
	burned.RevocationState = "BURNED"
	if AcceptingVotes(&burned, now) == nil {
		t.Fatal("burned epoch still reading VOTING accepted votes")
	}
	active := e
	active.Status = domain.EpochActive
	if AcceptingVotes(&active, now) == nil {
		t.Fatal("non-voting epoch accepted votes")
	}
}
