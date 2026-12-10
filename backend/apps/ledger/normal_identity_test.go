package ledger

import (
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	phoenixcrypto "github.com/phoenixmesh/phoenixmesh/phoenix/crypto"
	"github.com/phoenixmesh/phoenixmesh/phoenix/domain"
	"github.com/phoenixmesh/phoenixmesh/phoenix/identity"
)

// fakeCoordinator serves a controllable /api/epoch/authorization response.
type fakeCoordinator struct {
	mu     sync.Mutex
	status int
	body   any
}

func (f *fakeCoordinator) set(status int, body any) {
	f.mu.Lock()
	f.status, f.body = status, body
	f.mu.Unlock()
}

func (f *fakeCoordinator) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	status, body := f.status, f.body
	f.mu.Unlock()
	if status == 0 {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

type ledgerClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *ledgerClock) Now() time.Time  { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *ledgerClock) Set(t time.Time) { c.mu.Lock(); c.t = t; c.mu.Unlock() }

// recoveryScenario is one epoch authorization signed by a 3-member quorum.
type recoveryScenario struct {
	auth       domain.EpochAuthorization
	hash       string
	issuer     ed25519.PrivateKey
	signatures map[string]string
}

type f5Fixture struct {
	clock   *ledgerClock
	coord   *fakeCoordinator
	ledger  *Server
	members map[string]ed25519.PrivateKey
	normal  ed25519.PrivateKey
}

func newF5Fixture(t *testing.T) *f5Fixture {
	t.Helper()
	f := &f5Fixture{clock: &ledgerClock{t: time.Now().UTC().Truncate(time.Second)}, coord: &fakeCoordinator{}, members: map[string]ed25519.PrivateKey{}}
	keys := map[string]ed25519.PublicKey{}
	for _, id := range []string{"peer-1", "peer-2", "peer-3"} {
		keys[id], f.members[id], _ = phoenixcrypto.NewKey()
	}
	_, f.normal = phoenixcrypto.DeterministicKey("normal-iam")
	srv := httptest.NewServer(f.coord)
	t.Cleanup(srv.Close)
	f.ledger = New(srv.URL, "", Config{MemberKeys: keys})
	f.ledger.now = f.clock.Now
	f.coord.set(http.StatusNotFound, map[string]any{"ok": false, "error": "no epoch"})
	return f
}

// scenario builds an authorization over resources/workloads, signed by
// signers (epoch-vote domain), valid from now for lifetime.
func (f *f5Fixture) scenario(t *testing.T, suffix string, resources, workloads []string, lifetime time.Duration, signers ...string) recoveryScenario {
	t.Helper()
	now := f.clock.Now()
	pub, priv, _ := phoenixcrypto.NewKey()
	a := domain.EpochAuthorization{EpochID: "PHX-" + suffix, IncidentID: "INC-" + suffix, CreatedAt: now.Add(-time.Second), ExpiresAt: now.Add(-time.Second).Add(lifetime), Threshold: 3, AuthorizedWorkloads: workloads, AuthorizedResources: resources, MaximumCredentialTTL: 30, TrustSnapshotHash: phoenixcrypto.Hash([]byte("capsule")), EphemeralIssuerPublicKey: phoenixcrypto.EncodePublic(pub)}
	b, _ := json.Marshal(a)
	r := recoveryScenario{auth: a, hash: phoenixcrypto.Hash(b), issuer: priv, signatures: map[string]string{}}
	for _, id := range signers {
		sig, err := phoenixcrypto.SignDomain(f.members[id], phoenixcrypto.DomainEpochVote, r.hash)
		if err != nil {
			t.Fatal(err)
		}
		r.signatures[id] = sig
	}
	return r
}

func (r recoveryScenario) report(status, revocation string) map[string]any {
	return map[string]any{"epoch_id": r.auth.EpochID, "status": status, "public_key": r.auth.EphemeralIssuerPublicKey, "revocation_state": revocation, "expires_at": r.auth.ExpiresAt, "threshold": 3, "signatures": r.signatures, "authorization_hash": r.hash, "authorization": r.auth}
}

// normalToken is a valid normal-IAM credential issued at the ledger's now.
func (f *f5Fixture) normalToken(t *testing.T) string {
	t.Helper()
	now := f.clock.Now()
	tok, err := identity.Issue(f.normal, identity.Claims{Iss: "https://normal-iam.local", Sub: "spiffe://phoenix.local/normal/payment-api", Aud: "ledger-service", Iat: now.Unix(), Nbf: now.Add(-time.Second).Unix(), Exp: now.Add(15 * time.Second).Unix(), JTI: phoenixcrypto.Nonce(), WorkloadID: "payment-api", Permissions: []string{"ledger:write"}, IssuerKeyID: "normal-iam-1"})
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

// recoveryToken is a credential minted by the epoch's ephemeral issuer.
func (f *f5Fixture) recoveryToken(t *testing.T, r recoveryScenario) string {
	t.Helper()
	now := f.clock.Now()
	iss := "spiffe://phoenix.local/recovery/" + r.auth.EpochID
	tok, err := identity.Issue(r.issuer, identity.Claims{Iss: iss, Sub: iss + "/payment-api", Aud: "ledger-service", Iat: now.Unix(), Nbf: now.Add(-time.Second).Unix(), Exp: now.Add(20 * time.Second).Unix(), JTI: phoenixcrypto.Nonce(), EpochID: r.auth.EpochID, IncidentID: r.auth.IncidentID, WorkloadID: "payment-api", CapsuleHash: r.auth.TrustSnapshotHash, Permissions: []string{"ledger:write"}, IssuerKeyID: "epoch-" + r.auth.EpochID})
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func (f *f5Fixture) accepts(t *testing.T, token string) error {
	t.Helper()
	_, err := f.ledger.verify(token)
	return err
}

var (
	ledgerOnly  = []string{"ledger-service"}
	paymentOnly = []string{"payment-api"}
	allSigners  = []string{"peer-1", "peer-2", "peer-3"}
)

// F5: during a quorum-authorized recovery covering this ledger, a normal-IAM
// token is refused even if it was issued before the compromise, while the
// recovery credential is accepted. When recovery ends, normal tokens work.
func TestNormalTokensSuspendedDuringCoveringRecovery(t *testing.T) {
	f := newF5Fixture(t)
	// Before any recovery: normal identity works.
	issuedBeforeCompromise := f.normalToken(t)
	if err := f.accepts(t, issuedBeforeCompromise); err != nil {
		t.Fatalf("healthy normal token refused: %v", err)
	}
	r := f.scenario(t, "RECOVER1", ledgerOnly, paymentOnly, 5*time.Minute, allSigners...)
	f.coord.set(200, r.report("ACTIVE", "NONE"))

	// The token issued before the compromise does not bypass recovery.
	if err := f.accepts(t, issuedBeforeCompromise); err == nil || !strings.Contains(err.Error(), "suspended") {
		t.Fatalf("pre-compromise normal token accepted during recovery: %v", err)
	}
	if err := f.accepts(t, f.normalToken(t)); err == nil {
		t.Fatal("fresh normal token accepted during recovery")
	}
	// The recovery-authorized credential is accepted.
	if err := f.accepts(t, f.recoveryToken(t, r)); err != nil {
		t.Fatalf("valid recovery token refused: %v", err)
	}
	// DEGRADED is still an active recovery for this purpose.
	f.coord.set(200, r.report("DEGRADED", "NONE"))
	if err := f.accepts(t, f.normalToken(t)); err == nil {
		t.Fatal("normal token accepted during DEGRADED recovery")
	}
}

// F5: the ledger records the recovery itself. A coordinator that stops
// reporting it (unreachable, 404 without an end report, or reporting another
// epoch) does not lift the suspension before the signed expiry.
func TestNormalTokenSuspensionSurvivesCoordinatorSilence(t *testing.T) {
	f := newF5Fixture(t)
	r := f.scenario(t, "RECOVER2", ledgerOnly, paymentOnly, 5*time.Minute, allSigners...)
	f.coord.set(200, r.report("ACTIVE", "NONE"))
	if err := f.accepts(t, f.normalToken(t)); err == nil {
		t.Fatal("normal token accepted during recovery")
	}
	other := f.scenario(t, "OTHER001", []string{"other-service"}, paymentOnly, 5*time.Minute, allSigners...)
	for name, set := range map[string]func(){
		"coordinator unreachable": func() { f.coord.set(0, nil) },
		"404 without end report":  func() { f.coord.set(404, map[string]any{"ok": false, "error": "no epoch"}) },
		"404 ending another epoch": func() {
			f.coord.set(404, map[string]any{"ok": false, "error": "no epoch", "ended_epoch_id": "PHX-ELSEWHER"})
		},
		"different epoch reported": func() { f.coord.set(200, other.report("ACTIVE", "NONE")) },
		"revocation of a different authorization": func() {
			forged := r.report("REVOKED", "BURNED")
			forged["authorization_hash"] = phoenixcrypto.Hash([]byte("different authorization"))
			f.coord.set(200, forged)
		},
	} {
		set()
		if err := f.accepts(t, f.normalToken(t)); err == nil {
			t.Fatalf("%s: suspension lifted", name)
		}
	}
	// It lapses at the signed expiry, on the ledger's own clock.
	f.coord.set(0, nil)
	f.clock.Set(r.auth.ExpiresAt)
	if err := f.accepts(t, f.normalToken(t)); err != nil {
		t.Fatalf("normal token refused after the recovery expired: %v", err)
	}
}

// F5: explicit end reports for the same epoch restore normal identity.
func TestNormalTokensReturnWhenRecoveryEnds(t *testing.T) {
	for name, end := range map[string]func(r recoveryScenario) (int, any){
		"burned":  func(r recoveryScenario) (int, any) { return 200, r.report("REVOKED", "BURNED") },
		"revoked": func(r recoveryScenario) (int, any) { return 200, r.report("REVOKED", "SIGNER_QUARANTINED") },
		"expired": func(r recoveryScenario) (int, any) { return 200, r.report("EXPIRED", "NONE") },
		"reset": func(r recoveryScenario) (int, any) {
			return 404, map[string]any{"ok": false, "error": "no epoch", "ended_epoch_id": r.auth.EpochID}
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newF5Fixture(t)
			r := f.scenario(t, "RECOVER3", ledgerOnly, paymentOnly, 5*time.Minute, allSigners...)
			f.coord.set(200, r.report("ACTIVE", "NONE"))
			recoveryToken := f.recoveryToken(t, r)
			if err := f.accepts(t, f.normalToken(t)); err == nil {
				t.Fatal("normal token accepted during recovery")
			}
			f.coord.set(end(r))
			if err := f.accepts(t, f.normalToken(t)); err != nil {
				t.Fatalf("normal token still refused after recovery %s: %v", name, err)
			}
			// An ended recovery authorizes nothing.
			if err := f.accepts(t, recoveryToken); err == nil {
				t.Fatalf("recovery token accepted after recovery %s", name)
			}
		})
	}
}

// F5: a recovery that does not cover this ledger, or covers another
// workload, does not suspend normal identity here.
func TestNormalTokensUnaffectedByUnrelatedRecovery(t *testing.T) {
	for name, scope := range map[string][2][]string{
		"other resource": {{"other-service"}, paymentOnly},
		"other workload": {ledgerOnly, {"reporting-api"}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newF5Fixture(t)
			r := f.scenario(t, "UNRELATE", scope[0], scope[1], 5*time.Minute, allSigners...)
			f.coord.set(200, r.report("ACTIVE", "NONE"))
			if err := f.accepts(t, f.normalToken(t)); err != nil {
				t.Fatalf("normal token refused for an uncovered scope: %v", err)
			}
		})
	}
}

// F5: only a quorum-verified, valid, active authorization suspends normal
// identity (a coordinator cannot fabricate one), and none of these authorize
// recovery credentials either.
func TestInvalidRecoveryReportsNeitherSuspendNorAuthorize(t *testing.T) {
	cases := map[string]func(t *testing.T, f *f5Fixture) (recoveryScenario, map[string]any){
		"two signatures": func(t *testing.T, f *f5Fixture) (recoveryScenario, map[string]any) {
			r := f.scenario(t, "INVALID1", ledgerOnly, paymentOnly, 5*time.Minute, "peer-1", "peer-2")
			return r, r.report("ACTIVE", "NONE")
		},
		"witness-domain signatures": func(t *testing.T, f *f5Fixture) (recoveryScenario, map[string]any) {
			r := f.scenario(t, "INVALID2", ledgerOnly, paymentOnly, 5*time.Minute)
			for id, priv := range f.members {
				r.signatures[id], _ = phoenixcrypto.SignDomain(priv, phoenixcrypto.DomainCapsuleWitness, r.hash)
			}
			return r, r.report("ACTIVE", "NONE")
		},
		"lifetime over 10 minutes": func(t *testing.T, f *f5Fixture) (recoveryScenario, map[string]any) {
			r := f.scenario(t, "INVALID3", ledgerOnly, paymentOnly, 10*time.Minute+time.Second, allSigners...)
			return r, r.report("ACTIVE", "NONE")
		},
		"burned": func(t *testing.T, f *f5Fixture) (recoveryScenario, map[string]any) {
			r := f.scenario(t, "INVALID4", ledgerOnly, paymentOnly, 5*time.Minute, allSigners...)
			return r, r.report("ACTIVE", "BURNED")
		},
		"voting only": func(t *testing.T, f *f5Fixture) (recoveryScenario, map[string]any) {
			r := f.scenario(t, "INVALID5", ledgerOnly, paymentOnly, 5*time.Minute, allSigners...)
			return r, r.report("VOTING", "NONE")
		},
	}
	for name, build := range cases {
		t.Run(name, func(t *testing.T) {
			f := newF5Fixture(t)
			r, report := build(t, f)
			f.coord.set(200, report)
			if err := f.accepts(t, f.normalToken(t)); err != nil {
				t.Fatalf("invalid recovery report suspended normal identity: %v", err)
			}
			if err := f.accepts(t, f.recoveryToken(t, r)); err == nil {
				t.Fatal("invalid recovery report authorized a recovery token")
			}
		})
	}
}
