package recovery

import (
	"errors"
	"github.com/phoenixmesh/phoenixmesh/phoenix/domain"
	"time"
)

// RevocationNone is the only revocation state in which an epoch may be
// authorized, activated, accept votes, or issue credentials.
const RevocationNone = "NONE"

var transitions = map[domain.EpochStatus]map[domain.EpochStatus]bool{
	domain.EpochProposed:   {domain.EpochVoting: true, domain.EpochFailed: true},
	domain.EpochVoting:     {domain.EpochAuthorized: true, domain.EpochFailed: true, domain.EpochExpired: true},
	domain.EpochAuthorized: {domain.EpochActive: true, domain.EpochRevoking: true, domain.EpochExpired: true},
	domain.EpochActive:     {domain.EpochDegraded: true, domain.EpochRevoking: true, domain.EpochExpired: true},
	domain.EpochDegraded:   {domain.EpochActive: true, domain.EpochRevoking: true, domain.EpochExpired: true},
	domain.EpochRevoking:   {domain.EpochRevoked: true},
}

// grantsAuthority lists the states in which an epoch holds recovery authority.
// Entering any of them requires an unexpired, unrevoked epoch.
var grantsAuthority = map[domain.EpochStatus]bool{
	domain.EpochAuthorized: true,
	domain.EpochActive:     true,
	domain.EpochDegraded:   true,
}

// Expired reports whether the epoch has reached its expiry instant. The
// boundary is inclusive: at now == ExpiresAt the epoch is already expired.
// A zero ExpiresAt counts as expired, so a missing bound fails closed.
// Usable, Transition and AcceptingVotes all use this single rule.
func Expired(e *domain.RecoveryEpoch, now time.Time) bool {
	return !now.Before(e.ExpiresAt)
}

func Transition(e *domain.RecoveryEpoch, next domain.EpochStatus, now time.Time) error {
	if Expired(e, now) && next != domain.EpochExpired && next != domain.EpochRevoking && next != domain.EpochRevoked {
		return errors.New("epoch expired")
	}
	if grantsAuthority[next] && e.RevocationState != RevocationNone {
		return errors.New("epoch revoked: " + e.RevocationState)
	}
	if !transitions[e.Status][next] {
		return errors.New("illegal epoch transition: " + string(e.Status) + " -> " + string(next))
	}
	e.Status = next
	return nil
}

func Usable(e *domain.RecoveryEpoch, now time.Time) bool {
	return (e.Status == domain.EpochActive || e.Status == domain.EpochDegraded) && !Expired(e, now) && e.RevocationState == RevocationNone
}

// AcceptingVotes reports why an epoch cannot accept a recovery vote, or nil
// when it can. Status alone is not sufficient: a burned epoch may still read
// VOTING because VOTING -> REVOKING is not a legal transition.
func AcceptingVotes(e *domain.RecoveryEpoch, now time.Time) error {
	if e.Status != domain.EpochVoting {
		return errors.New("epoch not accepting votes")
	}
	if Expired(e, now) {
		return errors.New("epoch not accepting votes: epoch expired")
	}
	if e.RevocationState != RevocationNone {
		return errors.New("epoch not accepting votes: revocation state " + e.RevocationState)
	}
	return nil
}
