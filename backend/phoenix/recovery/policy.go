package recovery

import (
	"errors"
	"fmt"
	"strings"
	"time"

	phoenixcrypto "github.com/phoenixmesh/phoenixmesh/phoenix/crypto"
	"github.com/phoenixmesh/phoenixmesh/phoenix/domain"
)

// Recovery policy limits shared by every component that authorizes or relies
// on a recovery epoch: the coordinator that proposes it, each peer that votes
// for it, and the ledger that accepts its credentials. These values are the
// ones the project already enforces elsewhere (3-of-5 quorum in settings and
// the ledger, a 120 s credential ceiling in the ledger and peer, the
// payment-api / ledger-service / ledger:* scope in policy/workload.rego and
// apps/ledger), plus the approved 10-minute maximum epoch lifetime.
const (
	RequiredThreshold       = 3
	MaxEpochLifetime        = 10 * time.Minute
	MaxCredentialTTLSeconds = 120
)

var (
	policyWorkloads = map[string]bool{"payment-api": true}
	policyResources = map[string]bool{"ledger-service": true}
	policyActions   = map[string]bool{"ledger:read": true, "ledger:write": true}
)

// ValidateAuthorization performs the structural, canonical-field and lifetime
// checks on a signed epoch authorization that do not depend on who is
// checking. Peers apply it before voting; the ledger applies it before
// trusting a quorum-signed authorization. now is the checker's own clock.
func ValidateAuthorization(a domain.EpochAuthorization, now time.Time) error {
	if !canonicalID(a.EpochID, "PHX-") || !canonicalID(a.IncidentID, "INC-") {
		return errors.New("authorization epoch or incident identifier is not canonical")
	}
	if a.Threshold != RequiredThreshold {
		return fmt.Errorf("authorization threshold must be %d", RequiredThreshold)
	}
	if a.CreatedAt.IsZero() || a.ExpiresAt.IsZero() || !a.CreatedAt.Before(a.ExpiresAt) {
		return errors.New("authorization validity window is malformed")
	}
	if a.ExpiresAt.Sub(a.CreatedAt) > MaxEpochLifetime {
		return fmt.Errorf("authorization lifetime exceeds maximum of %s", MaxEpochLifetime)
	}
	if a.CreatedAt.After(now) {
		return errors.New("authorization created in the future")
	}
	if !now.Before(a.ExpiresAt) {
		return errors.New("authorization expired")
	}
	if a.MaximumCredentialTTL <= 0 || a.MaximumCredentialTTL > MaxCredentialTTLSeconds {
		return errors.New("authorization credential TTL outside policy")
	}
	if !distinctNonEmpty(a.AuthorizedWorkloads) || !distinctNonEmpty(a.AuthorizedResources) {
		return errors.New("authorization scope lists must be non-empty and distinct")
	}
	if !phoenixcrypto.IsCanonicalHash(a.TrustSnapshotHash) {
		return errors.New("authorization trust snapshot hash missing or not canonical")
	}
	if _, err := phoenixcrypto.DecodePublic(a.EphemeralIssuerPublicKey); err != nil {
		return errors.New("authorization issuer key invalid")
	}
	return nil
}

// ValidateCapsulePolicy checks that a Trust Capsule stays inside the recovery
// policy. A peer refuses to witness a capsule that fails it.
func ValidateCapsulePolicy(c domain.TrustCapsule) error {
	if c.CapsuleID == "" || c.Version < 1 || c.ImageDigest == "" || c.ConfigHash == "" {
		return errors.New("capsule identity, version, image digest and config hash are required")
	}
	if !policyWorkloads[c.WorkloadID] {
		return errors.New("capsule workload outside recovery policy")
	}
	if !distinctNonEmpty(c.AllowedResources) || !distinctNonEmpty(c.AllowedActions) {
		return errors.New("capsule resources and actions must be non-empty and distinct")
	}
	for _, r := range c.AllowedResources {
		if !policyResources[r] {
			return fmt.Errorf("capsule resource %q outside recovery policy", r)
		}
	}
	for _, a := range c.AllowedActions {
		if !policyActions[a] {
			return fmt.Errorf("capsule action %q outside recovery policy", a)
		}
	}
	if c.MaximumEmergencyTTL <= 0 || c.MaximumEmergencyTTL > MaxCredentialTTLSeconds {
		return errors.New("capsule emergency TTL outside recovery policy")
	}
	return nil
}

// ValidateAuthorizationScope binds an authorization to a capsule the checker
// already trusts: exactly that capsule's workload, resources drawn only from
// it, and a credential TTL no longer than it allows. The caller must have
// established that a.TrustSnapshotHash is that capsule's hash.
func ValidateAuthorizationScope(a domain.EpochAuthorization, c domain.TrustCapsule) error {
	if len(a.AuthorizedWorkloads) != 1 || a.AuthorizedWorkloads[0] != c.WorkloadID {
		return errors.New("authorized workloads do not match the trusted capsule")
	}
	allowed := map[string]bool{}
	for _, r := range c.AllowedResources {
		allowed[r] = true
	}
	for _, r := range a.AuthorizedResources {
		if !allowed[r] {
			return fmt.Errorf("authorized resource %q not allowed by the trusted capsule", r)
		}
	}
	if a.MaximumCredentialTTL > c.MaximumEmergencyTTL {
		return errors.New("authorized credential TTL exceeds the trusted capsule's emergency TTL")
	}
	return nil
}

// canonicalID matches the identifiers the coordinator generates:
// prefix + 8 characters from the upper-cased base64url alphabet.
func canonicalID(id, prefix string) bool {
	if len(id) != len(prefix)+8 || !strings.HasPrefix(id, prefix) {
		return false
	}
	for _, c := range id[len(prefix):] {
		if !(c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func distinctNonEmpty(xs []string) bool {
	if len(xs) == 0 {
		return false
	}
	seen := map[string]bool{}
	for _, x := range xs {
		if x == "" || seen[x] {
			return false
		}
		seen[x] = true
	}
	return true
}
