package ledger

import (
	"encoding/json"
	"errors"
	"time"

	phoenixcrypto "github.com/phoenixmesh/phoenixmesh/phoenix/crypto"
	"github.com/phoenixmesh/phoenixmesh/phoenix/domain"
	"github.com/phoenixmesh/phoenixmesh/phoenix/recovery"
)

// ledgerResource is the resource identity this service protects. It is the
// audience every accepted credential must carry.
const ledgerResource = "ledger-service"

// epochState is the coordinator's /api/epoch/authorization response. Only the
// quorum-signed Authorization inside it is trusted on its own; everything
// else is cross-checked against it.
type epochState struct {
	EpochID           string                    `json:"epoch_id"`
	Status            string                    `json:"status"`
	PublicKey         string                    `json:"public_key"`
	RevocationState   string                    `json:"revocation_state"`
	ExpiresAt         time.Time                 `json:"expires_at"`
	Threshold         int                       `json:"threshold"`
	Signatures        map[string]string         `json:"signatures"`
	AuthorizationHash string                    `json:"authorization_hash"`
	Authorization     domain.EpochAuthorization `json:"authorization"`
	// On 404, the coordinator names the epoch that an explicit reset ended.
	EndedEpochID string `json:"ended_epoch_id"`
}

// recoveryRecord is an active recovery the ledger has itself verified as
// quorum-signed. It is kept until the signed expiry or an explicit end report
// for the same epoch, so the coordinator going silent cannot lift it.
type recoveryRecord struct {
	authorizationHash string
	expiresAt         time.Time
	workloads         []string
	resources         []string
}

func (s *Server) fetchEpochState() (epochState, int, error) {
	var a epochState
	resp, err := s.client.Get(s.Coordinator + "/api/epoch/authorization")
	if err != nil {
		return a, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 && resp.StatusCode != 404 {
		return a, resp.StatusCode, errors.New("recovery epoch unavailable")
	}
	if err = json.NewDecoder(resp.Body).Decode(&a); err != nil && resp.StatusCode == 200 {
		return a, resp.StatusCode, err
	}
	return a, resp.StatusCode, nil
}

// quorumAuthorization independently validates everything about a reported
// epoch that does not depend on a particular token: canonical structure and
// lifetime (recovery.ValidateAuthorization, on the ledger's own clock),
// consistency between the signed authorization and the surrounding report,
// and at least the required number of epoch-vote signatures by distinct
// registered members. Status and revocation are checked by the caller.
func (s *Server) quorumAuthorization(a epochState, now time.Time) (domain.EpochAuthorization, error) {
	auth := a.Authorization
	authBytes, _ := json.Marshal(auth)
	computed := phoenixcrypto.Hash(authBytes)
	validSignatures := 0
	for id, sig := range a.Signatures {
		if pub, ok := s.memberKeys[id]; ok && phoenixcrypto.VerifyDomain(pub, phoenixcrypto.DomainEpochVote, computed, sig) {
			validSignatures++
		}
	}
	if a.Threshold != s.memberThreshold || auth.Threshold != s.memberThreshold || validSignatures < s.memberThreshold ||
		computed != a.AuthorizationHash || auth.EpochID != a.EpochID || auth.EphemeralIssuerPublicKey != a.PublicKey || !a.ExpiresAt.Equal(auth.ExpiresAt) {
		return auth, errors.New("epoch authorization invalid or revoked")
	}
	if err := recovery.ValidateAuthorization(auth, now); err != nil {
		return auth, errors.New("epoch authorization invalid or revoked: " + err.Error())
	}
	return auth, nil
}

func activeStatus(status, revocation string) bool {
	return (status == "ACTIVE" || status == "DEGRADED") && revocation == "NONE"
}

// observe updates the ledger's own record of active recoveries from a
// coordinator report. A record is created only from a quorum-verified active
// authorization. It is removed early only by an explicit report that the same
// epoch (same signed authorization) is no longer active, or that a reset ended
// it; an unreachable coordinator, a missing epoch or a different epoch does
// not remove it. Records also lapse at their signed expiry.
func (s *Server) observe(a epochState, status int, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, r := range s.recoveries {
		if !now.Before(r.expiresAt) {
			delete(s.recoveries, id)
		}
	}
	switch status {
	case 200:
		if auth, err := s.quorumAuthorization(a, now); err == nil && activeStatus(a.Status, a.RevocationState) {
			s.recoveries[auth.EpochID] = recoveryRecord{authorizationHash: a.AuthorizationHash, expiresAt: auth.ExpiresAt, workloads: append([]string(nil), auth.AuthorizedWorkloads...), resources: append([]string(nil), auth.AuthorizedResources...)}
			return
		}
		if r, ok := s.recoveries[a.EpochID]; ok && r.authorizationHash == a.AuthorizationHash && !activeStatus(a.Status, a.RevocationState) && a.Status != "AUTHORIZED" {
			delete(s.recoveries, a.EpochID)
		}
	case 404:
		if a.EndedEpochID != "" {
			delete(s.recoveries, a.EndedEpochID)
		}
	}
}

// coveredByRecovery reports whether an active recovery known to the ledger
// covers this resource for this workload.
func (s *Server) coveredByRecovery(resource, workload string, now time.Time) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, r := range s.recoveries {
		if now.Before(r.expiresAt) && has(r.resources, resource) && has(r.workloads, workload) {
			return id, true
		}
	}
	return "", false
}

// normalIdentityAllowed applies F5: a normal-IAM credential may not be used
// for a resource and workload that a quorum-authorized recovery currently
// covers, however and whenever the credential was issued.
func (s *Server) normalIdentityAllowed(workload string) error {
	a, status, err := s.fetchEpochState()
	now := s.now()
	if err == nil {
		s.observe(a, status, now)
	}
	if epoch, covered := s.coveredByRecovery(ledgerResource, workload, now); covered {
		return errors.New("normal identity suspended: active recovery " + epoch + " covers this resource")
	}
	return nil
}
