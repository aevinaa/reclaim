package coordinator

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	phoenixcrypto "github.com/phoenixmesh/phoenixmesh/phoenix/crypto"
	"github.com/phoenixmesh/phoenixmesh/phoenix/domain"
	"github.com/phoenixmesh/phoenixmesh/phoenix/peer"
	"github.com/phoenixmesh/phoenixmesh/phoenix/protocol"
)

// testClock is a manually advanced clock for epoch lifecycle decisions.
type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *testClock) Now() time.Time  { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *testClock) Set(t time.Time) { c.mu.Lock(); c.t = t; c.mu.Unlock() }

// hookedPeer wraps a real peer handler. After the peer has signed a vote, and
// before the response reaches the coordinator, it runs afterSign. This models
// events that happen while the vote is in flight without sleeping.
type hookedPeer struct {
	mu        sync.Mutex
	afterSign func()
	signs     int
}

func (h *hookedPeer) setAfterSign(f func()) { h.mu.Lock(); h.afterSign = f; h.mu.Unlock() }
func (h *hookedPeer) signCount() int        { h.mu.Lock(); defer h.mu.Unlock(); return h.signs }

func (h *hookedPeer) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/internal/sign-vote" {
			next.ServeHTTP(w, r)
			return
		}
		rec := httptest.NewRecorder()
		next.ServeHTTP(rec, r)
		h.mu.Lock()
		h.signs++
		hook := h.afterSign
		h.mu.Unlock()
		if hook != nil {
			hook()
		}
		for k, v := range rec.Header() {
			w.Header()[k] = v
		}
		w.WriteHeader(rec.Code)
		_, _ = w.Write(rec.Body.Bytes())
	})
}

type voteFixture struct {
	s     *State
	coord *httptest.Server
	clock *testClock
	peers map[string]*hookedPeer
}

// newVoteFixture starts five real peer handlers and a coordinator with an
// injected clock, makes every peer verified with a signed heartbeat, and
// declares an epoch that is VOTING with zero votes.
func newVoteFixture(t *testing.T) *voteFixture {
	t.Helper()
	// The clock starts at wall time so peer-side freshness checks, which use
	// the wall clock, agree with the epoch the coordinator declares.
	f := &voteFixture{clock: &testClock{t: time.Now()}, peers: map[string]*hookedPeer{}}
	urls := map[string]string{}
	for id, seed := range testSeeds {
		hp := &hookedPeer{}
		ts := httptest.NewServer(hp.wrap(peer.New(id, "http://unused", seed).Handler()))
		t.Cleanup(ts.Close)
		f.peers[id] = hp
		urls[id] = ts.URL
	}
	f.s = New(Config{PeerURLs: urls, Threshold: 3, EpochTTL: time.Minute, CredentialTTL: 30 * time.Second, IAMURL: "http://unused", PaymentURL: "http://unused"})
	f.s.now = f.clock.Now
	f.coord = httptest.NewServer(f.s.Handler())
	t.Cleanup(f.coord.Close)
	for id, seed := range testSeeds {
		priv, _ := phoenixcrypto.PrivateFromSeed(seed)
		m, _ := protocol.New("PEER_HEARTBEAT", id, "", "", 1, map[string]string{"integrity": "OK"}, priv, time.Now())
		if status, body := postJSON(t, f.coord.URL+"/internal/peer-message", m); status != 200 {
			t.Fatalf("heartbeat %s: %d %s", id, status, body)
		}
	}
	witnessCapsule(t, f.s)
	if status, body := postJSON(t, f.coord.URL+"/api/recovery/declare", nil); status != 201 {
		t.Fatalf("declare: %d %s", status, body)
	}
	return f
}

// witnessCapsule establishes KNOWN_GOOD the real way: every reachable,
// trusted peer receives the capsule, hashes and policy-checks it, and signs a
// capsule-witness signature that the coordinator verifies. Peers must have
// witnessed the capsule before they will vote for an authorization over it.
func witnessCapsule(t *testing.T, s *State) {
	t.Helper()
	s.collectWitnessesOnce(context.Background())
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.capsule.Status != capsuleKnownGood {
		t.Fatalf("capsule not known-good after witnessing: %s with %d witnesses", s.capsule.Status, len(s.capsule.Witnesses))
	}
}

func (f *voteFixture) vote(t *testing.T, id string) (int, []byte) {
	t.Helper()
	return postJSON(t, f.coord.URL+"/api/recovery/vote/"+id, nil)
}

func (f *voteFixture) mustVote(t *testing.T, ids ...string) {
	t.Helper()
	for _, id := range ids {
		if status, body := f.vote(t, id); status != 200 {
			t.Fatalf("vote %s: %d %s", id, status, body)
		}
	}
}

func (f *voteFixture) epoch() domain.RecoveryEpoch {
	f.s.mu.RLock()
	defer f.s.mu.RUnlock()
	return *f.s.epoch
}

func (f *voteFixture) votes() int {
	f.s.mu.RLock()
	defer f.s.mu.RUnlock()
	return f.s.collector.Count()
}

func (f *voteFixture) step() int {
	f.s.mu.RLock()
	defer f.s.mu.RUnlock()
	return f.s.currentStep
}

func (f *voteFixture) events(kind string) []domain.AuditEvent {
	out := []domain.AuditEvent{}
	for _, e := range f.s.chain.Events() {
		if e.EventType == kind {
			out = append(out, e)
		}
	}
	return out
}

var validCredentialRequest = map[string]any{"workload_id": "payment-api", "image_digest": "sha256:demo-payment-v1", "config_hash": "sha256:payment-config-v1", "audience": "ledger-service", "permissions": []string{"ledger:write"}}

func (f *voteFixture) credentialStatus(t *testing.T) int {
	t.Helper()
	status, _ := postJSON(t, f.coord.URL+"/api/credentials", validCredentialRequest)
	return status
}

// assertNotActivated checks that an epoch neither became usable nor recorded
// a completed authorization.
func (f *voteFixture) assertNotActivated(t *testing.T, wantVotes int) {
	t.Helper()
	e := f.epoch()
	if e.Status == domain.EpochAuthorized || e.Status == domain.EpochActive || e.Status == domain.EpochDegraded {
		t.Fatalf("epoch reached %s", e.Status)
	}
	if n := f.votes(); n != wantVotes {
		t.Fatalf("collector holds %d votes, want %d", n, wantVotes)
	}
	if n := len(e.AuthorizationSignatures); n != wantVotes {
		t.Fatalf("epoch carries %d authorization signatures, want %d", n, wantVotes)
	}
	if n := len(f.events("EPOCH_AUTHORIZED")); n != 0 {
		t.Fatalf("EPOCH_AUTHORIZED recorded %d times", n)
	}
	if f.step() == 9 {
		t.Fatal("recovery step advanced to completion")
	}
}

// Control: a quorum completed one nanosecond before expiry still activates.
func TestVoteImmediatelyBeforeExpiryActivates(t *testing.T) {
	f := newVoteFixture(t)
	f.mustVote(t, "peer-1", "peer-2")
	f.clock.Set(f.epoch().ExpiresAt.Add(-time.Nanosecond))
	f.mustVote(t, "peer-3")
	if e := f.epoch(); e.Status != domain.EpochActive {
		t.Fatalf("status %s, want ACTIVE", e.Status)
	}
	if n := len(f.events("EPOCH_AUTHORIZED")); n != 1 {
		t.Fatalf("EPOCH_AUTHORIZED recorded %d times, want 1", n)
	}
}

// Regression 4: the third signature was produced before expiry but arrives
// at the expiry instant. It must not be committed and must not activate.
func TestLateVoteRejectedAfterExpiry(t *testing.T) {
	f := newVoteFixture(t)
	f.mustVote(t, "peer-1", "peer-2")
	expiresAt := f.epoch().ExpiresAt
	f.peers["peer-3"].setAfterSign(func() { f.clock.Set(expiresAt) })
	if status, body := f.vote(t, "peer-3"); status != http.StatusConflict {
		t.Fatalf("late vote status %d %s, want 409", status, body)
	}
	if f.peers["peer-3"].signCount() != 1 {
		t.Fatal("test did not exercise the in-flight path")
	}
	f.assertNotActivated(t, 2)
	if len(f.events("RECOVERY_VOTE_REJECTED")) == 0 {
		t.Fatal("late vote rejection was not audited")
	}
	// Once expired, the coordinator must not even ask another peer to sign.
	if status, _ := f.vote(t, "peer-4"); status != http.StatusConflict {
		t.Fatalf("vote on expired epoch status %d, want 409", status)
	}
	if n := f.peers["peer-4"].signCount(); n != 0 {
		t.Fatalf("expired epoch solicited %d signatures", n)
	}
	f.assertNotActivated(t, 2)
	if status := f.credentialStatus(t); status != http.StatusForbidden {
		t.Fatalf("credential status %d, want 403", status)
	}
	if e := f.epoch(); e.Status != domain.EpochExpired {
		t.Fatalf("status %s after refresh, want EXPIRED", e.Status)
	}
}

// Regression 5: a burn during VOTING leaves the status field at VOTING (there
// is no legal VOTING -> REVOKING transition), so revocation state must block
// later votes, whether they start after the burn or are already in flight.
func TestBurnDuringVotingCannotActivate(t *testing.T) {
	// burn may run inside a peer handler goroutine, so it must not call t.Fatal.
	burn := func(f *voteFixture) int {
		resp, err := http.Post(f.coord.URL+"/api/actions/burn-epoch", "application/json", nil)
		if err != nil {
			return 0
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	t.Run("burn before vote", func(t *testing.T) {
		f := newVoteFixture(t)
		f.mustVote(t, "peer-1", "peer-2")
		if status := burn(f); status != 200 {
			t.Fatalf("burn status %d", status)
		}
		for _, id := range []string{"peer-3", "peer-4", "peer-5"} {
			if status, body := f.vote(t, id); status != http.StatusConflict {
				t.Fatalf("vote %s after burn: %d %s, want 409", id, status, body)
			}
			if n := f.peers[id].signCount(); n != 0 {
				t.Fatalf("burned epoch solicited a signature from %s", id)
			}
		}
		e := f.epoch()
		if e.Status != domain.EpochVoting || e.RevocationState != "BURNED" {
			t.Fatalf("status %s revocation %s", e.Status, e.RevocationState)
		}
		f.assertNotActivated(t, 2)
		if status := f.credentialStatus(t); status != http.StatusForbidden {
			t.Fatalf("credential status %d, want 403", status)
		}
	})
	t.Run("burn while vote in flight", func(t *testing.T) {
		f := newVoteFixture(t)
		f.mustVote(t, "peer-1", "peer-2")
		var burnStatus atomic.Int32
		f.peers["peer-3"].setAfterSign(func() { burnStatus.Store(int32(burn(f))) })
		if status, body := f.vote(t, "peer-3"); status != http.StatusConflict {
			t.Fatalf("in-flight vote after burn: %d %s, want 409", status, body)
		}
		if got := burnStatus.Load(); got != 200 {
			t.Fatalf("burn status %d", got)
		}
		f.assertNotActivated(t, 2)
		if e := f.epoch(); e.RevocationState != "BURNED" {
			t.Fatalf("revocation state %s", e.RevocationState)
		}
		if status := f.credentialStatus(t); status != http.StatusForbidden {
			t.Fatalf("credential status %d, want 403", status)
		}
	})
}

// Regression 6: when an activation transition is refused, the epoch is left
// unchanged and neither EPOCH_AUTHORIZED nor the completed step is recorded.
// activateEpochLocked is exercised directly because collectVote now rejects
// these states before reaching it; quorum itself is enforced by collectVote.
func TestFailedActivationDoesNotEmitEpochAuthorized(t *testing.T) {
	f := newVoteFixture(t)
	f.mustVote(t, "peer-1", "peer-2")
	stepBefore := f.step()
	expiresAt := f.epoch().ExpiresAt
	for _, tc := range []struct {
		name       string
		revocation string
		now        time.Time
	}{
		{"exactly at expiry", "NONE", expiresAt},
		{"after expiry", "NONE", expiresAt.Add(time.Second)},
		{"burned", "BURNED", expiresAt.Add(-time.Second)},
		{"signer quarantined", "SIGNER_QUARANTINED", expiresAt.Add(-time.Second)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f.s.mu.Lock()
			f.s.epoch.RevocationState = tc.revocation
			err := f.s.activateEpochLocked(3, tc.now)
			status, step := f.s.epoch.Status, f.s.currentStep
			f.s.epoch.RevocationState = "NONE"
			f.s.mu.Unlock()
			if err == nil {
				t.Fatal("activation accepted")
			}
			if status != domain.EpochVoting {
				t.Fatalf("status changed to %s", status)
			}
			if step != stepBefore {
				t.Fatalf("step changed to %d", step)
			}
			if n := len(f.events("EPOCH_AUTHORIZED")); n != 0 {
				t.Fatalf("EPOCH_AUTHORIZED recorded %d times", n)
			}
		})
	}
	if n := len(f.events("EPOCH_ACTIVATION_FAILED")); n != 4 {
		t.Fatalf("EPOCH_ACTIVATION_FAILED recorded %d times, want 4", n)
	}
}

// Regression 7: once an epoch is burned, revoked by signer quarantine, or at
// its expiry instant, the coordinator issues no further credentials.
func TestBurnedRevokedOrExpiredEpochCannotIssueCredentials(t *testing.T) {
	activate := func(t *testing.T) *voteFixture {
		f := newVoteFixture(t)
		f.mustVote(t, "peer-1", "peer-2", "peer-3")
		if e := f.epoch(); e.Status != domain.EpochActive {
			t.Fatalf("status %s, want ACTIVE", e.Status)
		}
		if status := f.credentialStatus(t); status != 200 {
			t.Fatalf("control credential status %d", status)
		}
		return f
	}
	t.Run("burned", func(t *testing.T) {
		f := activate(t)
		if status, _ := postJSON(t, f.coord.URL+"/api/actions/burn-epoch", nil); status != 200 {
			t.Fatal("burn failed")
		}
		if e := f.epoch(); e.Status != domain.EpochRevoked || e.RevocationState != "BURNED" {
			t.Fatalf("status %s revocation %s", e.Status, e.RevocationState)
		}
		if n := len(f.events("EPOCH_TRANSITION_FAILED")); n != 0 {
			t.Fatalf("burn of ACTIVE epoch recorded %d transition failures", n)
		}
		if status := f.credentialStatus(t); status != http.StatusForbidden {
			t.Fatalf("credential status %d, want 403", status)
		}
	})
	t.Run("signer quarantined", func(t *testing.T) {
		f := activate(t)
		f.s.mu.Lock()
		f.s.applyEvidenceLocked(TrustEvidence{PeerID: "peer-1", Verdict: "EQUIVOCATION", Reason: "test"})
		f.s.mu.Unlock()
		if e := f.epoch(); e.Status != domain.EpochRevoked {
			t.Fatalf("status %s, want REVOKED", e.Status)
		}
		if status := f.credentialStatus(t); status != http.StatusForbidden {
			t.Fatalf("credential status %d, want 403", status)
		}
	})
	t.Run("exactly at expiry", func(t *testing.T) {
		f := activate(t)
		f.clock.Set(f.epoch().ExpiresAt)
		if status := f.credentialStatus(t); status != http.StatusForbidden {
			t.Fatalf("credential status %d, want 403", status)
		}
		if e := f.epoch(); e.Status != domain.EpochExpired {
			t.Fatalf("status %s, want EXPIRED", e.Status)
		}
	})
}
