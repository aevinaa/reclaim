package recovery

import (
	"strings"
	"testing"
	"time"

	phoenixcrypto "github.com/phoenixmesh/phoenixmesh/phoenix/crypto"
	"github.com/phoenixmesh/phoenixmesh/phoenix/domain"
)

var policyNow = time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

func validAuthorization() domain.EpochAuthorization {
	pub, _ := phoenixcrypto.DeterministicKey("policy-test-issuer")
	return domain.EpochAuthorization{EpochID: "PHX-AB12CD34", IncidentID: "INC-AB12CD34", CreatedAt: policyNow.Add(-time.Minute), ExpiresAt: policyNow.Add(5 * time.Minute), Threshold: 3, AuthorizedWorkloads: []string{"payment-api"}, AuthorizedResources: []string{"ledger-service"}, MaximumCredentialTTL: 60, TrustSnapshotHash: phoenixcrypto.Hash([]byte("capsule")), EphemeralIssuerPublicKey: phoenixcrypto.EncodePublic(pub)}
}

func validCapsule() domain.TrustCapsule {
	return domain.TrustCapsule{CapsuleID: "capsule-payment-v1", Version: 1, WorkloadID: "payment-api", ImageDigest: "sha256:demo-payment-v1", ConfigHash: "sha256:payment-config-v1", AllowedResources: []string{"ledger-service"}, AllowedActions: []string{"ledger:write", "ledger:read"}, MaximumEmergencyTTL: 60}
}

func TestValidateAuthorization(t *testing.T) {
	if err := ValidateAuthorization(validAuthorization(), policyNow); err != nil {
		t.Fatalf("valid authorization rejected: %v", err)
	}
	exact := validAuthorization()
	exact.CreatedAt = policyNow.Add(-time.Second)
	exact.ExpiresAt = exact.CreatedAt.Add(MaxEpochLifetime)
	if err := ValidateAuthorization(exact, policyNow); err != nil {
		t.Fatalf("exactly 10-minute lifetime rejected: %v", err)
	}
	for name, mutate := range map[string]func(*domain.EpochAuthorization){
		"lifetime over 10 minutes": func(a *domain.EpochAuthorization) { a.ExpiresAt = a.CreatedAt.Add(MaxEpochLifetime + time.Second) },
		"expired at boundary":      func(a *domain.EpochAuthorization) { a.ExpiresAt = policyNow },
		"created in the future":    func(a *domain.EpochAuthorization) { a.CreatedAt = policyNow.Add(time.Second) },
		"inverted window":          func(a *domain.EpochAuthorization) { a.CreatedAt, a.ExpiresAt = a.ExpiresAt, a.CreatedAt },
		"zero created":             func(a *domain.EpochAuthorization) { a.CreatedAt = time.Time{} },
		"threshold 2":              func(a *domain.EpochAuthorization) { a.Threshold = 2 },
		"threshold 4":              func(a *domain.EpochAuthorization) { a.Threshold = 4 },
		"credential TTL zero":      func(a *domain.EpochAuthorization) { a.MaximumCredentialTTL = 0 },
		"credential TTL over 120":  func(a *domain.EpochAuthorization) { a.MaximumCredentialTTL = 121 },
		"missing snapshot":         func(a *domain.EpochAuthorization) { a.TrustSnapshotHash = "" },
		"non-canonical snapshot":   func(a *domain.EpochAuthorization) { a.TrustSnapshotHash = "capsule-1" },
		"uppercase snapshot":       func(a *domain.EpochAuthorization) { a.TrustSnapshotHash = strings.ToUpper(a.TrustSnapshotHash) },
		"empty epoch id":           func(a *domain.EpochAuthorization) { a.EpochID = "" },
		"non-canonical epoch id":   func(a *domain.EpochAuthorization) { a.EpochID = "epoch-1" },
		"lowercase incident id":    func(a *domain.EpochAuthorization) { a.IncidentID = "INC-ab12cd34" },
		"incident id wrong prefix": func(a *domain.EpochAuthorization) { a.IncidentID = "PHX-AB12CD34" },
		"no workloads":             func(a *domain.EpochAuthorization) { a.AuthorizedWorkloads = nil },
		"duplicate resource": func(a *domain.EpochAuthorization) {
			a.AuthorizedResources = []string{"ledger-service", "ledger-service"}
		},
		"empty resource":     func(a *domain.EpochAuthorization) { a.AuthorizedResources = []string{""} },
		"invalid issuer key": func(a *domain.EpochAuthorization) { a.EphemeralIssuerPublicKey = "not-a-key" },
		"missing issuer key": func(a *domain.EpochAuthorization) { a.EphemeralIssuerPublicKey = "" },
	} {
		a := validAuthorization()
		mutate(&a)
		if err := ValidateAuthorization(a, policyNow); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestValidateCapsulePolicy(t *testing.T) {
	if err := ValidateCapsulePolicy(validCapsule()); err != nil {
		t.Fatalf("valid capsule rejected: %v", err)
	}
	for name, mutate := range map[string]func(*domain.TrustCapsule){
		"foreign workload":    func(c *domain.TrustCapsule) { c.WorkloadID = "other-api" },
		"foreign resource":    func(c *domain.TrustCapsule) { c.AllowedResources = []string{"ledger-service", "iam-service"} },
		"escalated action":    func(c *domain.TrustCapsule) { c.AllowedActions = []string{"ledger:write", "iam:admin"} },
		"no actions":          func(c *domain.TrustCapsule) { c.AllowedActions = nil },
		"emergency TTL zero":  func(c *domain.TrustCapsule) { c.MaximumEmergencyTTL = 0 },
		"emergency TTL > 120": func(c *domain.TrustCapsule) { c.MaximumEmergencyTTL = 121 },
		"missing image":       func(c *domain.TrustCapsule) { c.ImageDigest = "" },
		"missing config":      func(c *domain.TrustCapsule) { c.ConfigHash = "" },
		"version zero":        func(c *domain.TrustCapsule) { c.Version = 0 },
	} {
		c := validCapsule()
		mutate(&c)
		if err := ValidateCapsulePolicy(c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestValidateAuthorizationScope(t *testing.T) {
	if err := ValidateAuthorizationScope(validAuthorization(), validCapsule()); err != nil {
		t.Fatalf("in-scope authorization rejected: %v", err)
	}
	for name, mutate := range map[string]func(*domain.EpochAuthorization){
		"foreign workload":       func(a *domain.EpochAuthorization) { a.AuthorizedWorkloads = []string{"other-api"} },
		"extra workload":         func(a *domain.EpochAuthorization) { a.AuthorizedWorkloads = []string{"payment-api", "other-api"} },
		"resource outside":       func(a *domain.EpochAuthorization) { a.AuthorizedResources = []string{"ledger-service", "iam-service"} },
		"TTL over capsule limit": func(a *domain.EpochAuthorization) { a.MaximumCredentialTTL = 61 },
	} {
		a := validAuthorization()
		mutate(&a)
		if err := ValidateAuthorizationScope(a, validCapsule()); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
