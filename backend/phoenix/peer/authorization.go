package peer

import (
	"errors"
	"net/http"
	"time"

	"github.com/phoenixmesh/phoenixmesh/phoenix/domain"
	"github.com/phoenixmesh/phoenixmesh/phoenix/recovery"
)

// Bounds on the peer's in-memory recovery state. Witnessed capsules change
// rarely; vote records expire with their (at most 10-minute) authorizations.
const (
	maxWitnessedCapsules = 16
	maxVoteRecords       = 256
)

// voteRecord remembers which authorization this peer signed for an epoch, so
// the coordinator cannot obtain a second, different authorization under the
// same epoch identifier.
type voteRecord struct {
	authorizationHash string
	expiresAt         time.Time
}

// rememberWitnessedLocked records a capsule this peer has itself hashed,
// policy-checked and signed as a witness. Only these capsules can later be
// named as the trust snapshot of an authorization this peer votes for.
func (s *Server) rememberWitnessedLocked(hash string, c domain.TrustCapsule) {
	if _, ok := s.witnessed[hash]; ok {
		return
	}
	if len(s.witnessedOrder) >= maxWitnessedCapsules {
		oldest := s.witnessedOrder[0]
		s.witnessedOrder = s.witnessedOrder[1:]
		delete(s.witnessed, oldest)
	}
	c.Witnesses, c.Status, c.Hash = nil, "", hash
	s.witnessed[hash] = c
	s.witnessedOrder = append(s.witnessedOrder, hash)
}

// authorizeVoteLocked performs every peer-side check that depends on this
// peer's own state. The caller has already verified the authorization hash
// and recovery.ValidateAuthorization. It returns an HTTP status and error;
// on success the vote is recorded and may be signed.
func (s *Server) authorizeVoteLocked(a domain.EpochAuthorization, hash string, now time.Time) (int, error) {
	trusted, ok := s.witnessed[a.TrustSnapshotHash]
	if !ok {
		return http.StatusConflict, errors.New("trust snapshot was not witnessed by this peer")
	}
	if err := recovery.ValidateAuthorizationScope(a, trusted); err != nil {
		return http.StatusBadRequest, err
	}
	for epoch, r := range s.votes {
		if !now.Before(r.expiresAt) {
			delete(s.votes, epoch)
		}
	}
	if prior, ok := s.votes[a.EpochID]; ok {
		if prior.authorizationHash != hash {
			return http.StatusConflict, errors.New("peer already voted for a different authorization in this epoch")
		}
		return http.StatusOK, nil
	}
	if len(s.votes) >= maxVoteRecords {
		return http.StatusServiceUnavailable, errors.New("peer vote record capacity reached")
	}
	s.votes[a.EpochID] = voteRecord{authorizationHash: hash, expiresAt: a.ExpiresAt}
	return http.StatusOK, nil
}
