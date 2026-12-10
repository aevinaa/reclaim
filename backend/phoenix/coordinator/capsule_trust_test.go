package coordinator

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/phoenixmesh/phoenixmesh/phoenix/audit"
	phoenixcrypto "github.com/phoenixmesh/phoenixmesh/phoenix/crypto"
	"github.com/phoenixmesh/phoenixmesh/phoenix/domain"
	"github.com/phoenixmesh/phoenixmesh/phoenix/peer"
	"github.com/phoenixmesh/phoenixmesh/phoenix/protocol"
)

// witnessGate fails a peer's /internal/witness while blocked, so tests can
// choose exactly which peers witness, without touching any other endpoint.
type witnessGate struct{ blocked atomic.Bool }

func (g *witnessGate) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/internal/witness" && g.blocked.Load() {
			http.Error(w, "witness unavailable", http.StatusServiceUnavailable)
			return
		}
		next.ServeHTTP(w, r)
	})
}

type trustFixture struct {
	s     *State
	coord *httptest.Server
	gates map[string]*witnessGate
	hooks map[string]*hookedPeer
}

// newTrustFixture starts five real peers (each behind a witness gate and a
// vote hook) and a coordinator whose peers are all verified by signed
// heartbeats. Peers listed in blocked cannot witness until unblocked.
func newTrustFixture(t *testing.T, blocked ...string) *trustFixture {
	t.Helper()
	f := &trustFixture{gates: map[string]*witnessGate{}, hooks: map[string]*hookedPeer{}}
	urls := map[string]string{}
	for id, seed := range testSeeds {
		g, h := &witnessGate{}, &hookedPeer{}
		ts := httptest.NewServer(g.wrap(h.wrap(peer.New(id, "http://unused", seed).Handler())))
		t.Cleanup(ts.Close)
		f.gates[id], f.hooks[id], urls[id] = g, h, ts.URL
	}
	for _, id := range blocked {
		f.gates[id].blocked.Store(true)
	}
	stub := okServer(t)
	f.s = New(Config{PeerURLs: urls, Threshold: 3, EpochTTL: time.Minute, CredentialTTL: 30 * time.Second, IAMURL: stub.URL, PaymentURL: stub.URL})
	f.coord = httptest.NewServer(f.s.Handler())
	t.Cleanup(f.coord.Close)
	f.heartbeat(t)
	return f
}

func (f *trustFixture) heartbeat(t *testing.T) {
	t.Helper()
	for id, seed := range testSeeds {
		priv, _ := phoenixcrypto.PrivateFromSeed(seed)
		m, _ := protocol.New("PEER_HEARTBEAT", id, "", "", uint64(time.Now().UnixNano()), map[string]string{"integrity": "OK"}, priv, time.Now())
		if status, body := postJSON(t, f.coord.URL+"/internal/peer-message", m); status != 200 && status != 403 {
			t.Fatalf("heartbeat %s: %d %s", id, status, body)
		}
	}
}

func (f *trustFixture) collect() { f.s.collectWitnessesOnce(context.Background()) }

func (f *trustFixture) capsule() (string, []string) {
	f.s.mu.RLock()
	defer f.s.mu.RUnlock()
	return f.s.capsule.Status, witnessIDs(f.s.capsule.Witnesses)
}

func (f *trustFixture) quarantine(id string) {
	f.s.mu.Lock()
	f.s.applyEvidenceLocked(TrustEvidence{PeerID: id, Verdict: "EQUIVOCATION", Reason: "test"})
	f.s.mu.Unlock()
}

func (f *trustFixture) revoke(id string) {
	f.s.mu.Lock()
	p := f.s.peers[id]
	p.Status = domain.PeerRevoked
	f.s.peers[id] = p
	f.s.mu.Unlock()
}

func (f *trustFixture) assertCapsule(t *testing.T, wantStatus string, wantWitnesses ...string) {
	t.Helper()
	status, ids := f.capsule()
	if status != wantStatus || strings.Join(ids, ",") != strings.Join(wantWitnesses, ",") {
		t.Fatalf("capsule %s %v, want %s %v", status, ids, wantStatus, wantWitnesses)
	}
}

func (f *trustFixture) events(kind string) []domain.AuditEvent { return eventsOf(f.s, kind) }

// F6: KNOWN_GOOD tracks witnesses that are trusted now. A quarantined or
// revoked witness stops counting; losing the threshold invalidates the
// capsule; only fresh signatures from currently trusted peers restore it.
func TestCapsuleTrustFollowsCurrentWitnessTrust(t *testing.T) {
	f := newTrustFixture(t, "peer-5")
	f.collect()
	f.assertCapsule(t, capsuleKnownGood, "peer-1", "peer-2", "peer-3", "peer-4")
	if n := len(f.events("CAPSULE_TRUSTED")); n != 1 {
		t.Fatalf("CAPSULE_TRUSTED recorded %d times", n)
	}

	// One witness quarantined: three trusted witnesses remain, still KNOWN_GOOD.
	f.quarantine("peer-1")
	f.assertCapsule(t, capsuleKnownGood, "peer-2", "peer-3", "peer-4")
	inv := f.events("CAPSULE_WITNESS_INVALIDATED")
	if len(inv) != 1 || inv[0].Actor != "peer-1" || inv[0].Payload["peer_status"] != string(domain.PeerQuarantined) {
		t.Fatalf("witness invalidation not audited: %+v", inv)
	}
	if n := len(f.events("CAPSULE_TRUST_INVALIDATED")); n != 0 {
		t.Fatal("capsule invalidated while threshold still met")
	}

	// A revoked witness does not count either: two remain, KNOWN_GOOD is lost
	// at the next point of use, and recovery cannot be declared.
	f.revoke("peer-2")
	if status, body := postJSON(t, f.coord.URL+"/api/recovery/declare", nil); status != http.StatusConflict || !strings.Contains(string(body), "not known-good") {
		t.Fatalf("declare with two trusted witnesses: %d %s", status, body)
	}
	f.assertCapsule(t, capsuleWitnessQuorumLost, "peer-3", "peer-4")
	lost := f.events("CAPSULE_TRUST_INVALIDATED")
	if len(lost) != 1 || lost[0].Payload["trusted_witnesses"] != 2 {
		t.Fatalf("trust invalidation not audited: %+v", lost)
	}
	if inv = f.events("CAPSULE_WITNESS_INVALIDATED"); len(inv) != 2 || inv[1].Actor != "peer-2" || inv[1].Payload["peer_status"] != string(domain.PeerRevoked) {
		t.Fatalf("revoked witness invalidation not audited: %+v", inv)
	}
	f.s.mu.RLock()
	noEpoch := f.s.epoch == nil
	f.s.mu.RUnlock()
	if !noEpoch {
		t.Fatal("epoch declared on an invalidated capsule")
	}

	// Re-witnessing: quarantined and revoked peers are never asked. With
	// peer-5 still unable to witness, the capsule stays invalid.
	f.collect()
	f.assertCapsule(t, capsuleWitnessQuorumLost, "peer-3", "peer-4")
	if n := len(f.events("CAPSULE_REWITNESSED")); n != 0 {
		t.Fatal("capsule restored without enough trusted witnesses")
	}
	// Once a third currently trusted peer signs, KNOWN_GOOD is restored.
	f.gates["peer-5"].blocked.Store(false)
	f.collect()
	f.assertCapsule(t, capsuleKnownGood, "peer-3", "peer-4", "peer-5")
	re := f.events("CAPSULE_REWITNESSED")
	if len(re) != 1 || re[0].Payload["witnesses"] != 3 {
		t.Fatalf("re-witnessing not audited: %+v", re)
	}
	if ids, _ := re[0].Payload["witness_peers"].([]string); strings.Join(ids, ",") != "peer-3,peer-4,peer-5" {
		t.Fatalf("re-witness peers %v", re[0].Payload["witness_peers"])
	}
	if err := audit.Verify(f.s.chain.Events(), f.s.auditPublic); err != nil {
		t.Fatal(err)
	}
	// Recovery can proceed again.
	if status, body := postJSON(t, f.coord.URL+"/api/recovery/declare", nil); status != 201 {
		t.Fatalf("declare after re-witnessing: %d %s", status, body)
	}
}

// F6: an explicit demo reset clears quarantine but does not revive struck
// witness signatures; the capsule stays invalid until fresh signatures arrive.
func TestResetDoesNotRestoreInvalidatedCapsule(t *testing.T) {
	t.Setenv("PHOENIX_LAB", "true")
	f := newTrustFixture(t, "peer-4", "peer-5")
	f.collect()
	f.assertCapsule(t, capsuleKnownGood, "peer-1", "peer-2", "peer-3")
	f.quarantine("peer-1")
	f.assertCapsule(t, capsuleWitnessQuorumLost, "peer-2", "peer-3")

	if status, body := postJSON(t, f.coord.URL+"/api/actions/reset", nil); status != 200 {
		t.Fatalf("reset: %d %s", status, body)
	}
	if got := peerStatus(f.s, "peer-1"); got != domain.PeerOffline {
		t.Fatalf("reset left peer-1 %s", got)
	}
	// Quarantine is cleared, but peer-1's old signature is not counted again.
	f.assertCapsule(t, capsuleWitnessQuorumLost, "peer-2", "peer-3")
	resets := f.events("DEMO_RESET")
	if len(resets) != 1 || resets[0].Payload["capsule_status"] != capsuleWitnessQuorumLost || resets[0].Payload["capsule_trusted_witnesses"] != 2 {
		t.Fatalf("reset audit does not reflect capsule state: %+v", resets)
	}
	if n := len(f.events("CAPSULE_REWITNESSED")) + len(f.events("CAPSULE_TRUSTED")); n != 1 {
		t.Fatalf("reset restored capsule trust (%d trust events)", n)
	}
	// Explicit re-witnessing after reset: peer-1 must sign afresh.
	witnessedBefore := len(f.events("CAPSULE_WITNESSED"))
	f.collect()
	f.assertCapsule(t, capsuleKnownGood, "peer-1", "peer-2", "peer-3")
	if n := len(f.events("CAPSULE_WITNESSED")) - witnessedBefore; n != 1 {
		t.Fatalf("expected one fresh witness signature after reset, got %d", n)
	}
	if n := len(f.events("CAPSULE_REWITNESSED")); n != 1 {
		t.Fatalf("CAPSULE_REWITNESSED recorded %d times", n)
	}
}

// F6: recovery does not proceed on a capsule that loses its trusted-witness
// threshold, whether the loss happens during voting or after activation.
func TestInvalidatedCapsuleStopsRecovery(t *testing.T) {
	t.Run("loss while a vote is in flight", func(t *testing.T) {
		f := newTrustFixture(t, "peer-4", "peer-5")
		f.collect()
		if status, body := postJSON(t, f.coord.URL+"/api/recovery/declare", nil); status != 201 {
			t.Fatalf("declare: %d %s", status, body)
		}
		for _, id := range []string{"peer-1", "peer-2"} {
			if status, body := postJSON(t, f.coord.URL+"/api/recovery/vote/"+id, nil); status != 200 {
				t.Fatalf("vote %s: %d %s", id, status, body)
			}
		}
		// While peer-3's vote is in flight, a witness is revoked.
		f.hooks["peer-3"].setAfterSign(func() { f.revoke("peer-1") })
		if status, body := postJSON(t, f.coord.URL+"/api/recovery/vote/peer-3", nil); status != http.StatusConflict || !strings.Contains(string(body), "known-good") {
			t.Fatalf("vote on invalidated capsule: %d %s", status, body)
		}
		f.s.mu.RLock()
		st, votes := f.s.epoch.Status, f.s.collector.Count()
		f.s.mu.RUnlock()
		if st != domain.EpochVoting || votes != 2 || len(f.events("EPOCH_AUTHORIZED")) != 0 {
			t.Fatalf("epoch advanced on invalidated capsule: %s with %d votes", st, votes)
		}
		// Further votes are refused before any peer is asked to sign.
		if status, _ := postJSON(t, f.coord.URL+"/api/recovery/vote/peer-2", nil); status != http.StatusConflict {
			t.Fatalf("vote status %d, want 409", status)
		}
	})
	t.Run("loss after activation blocks credentials", func(t *testing.T) {
		f := newTrustFixture(t, "peer-4", "peer-5")
		f.collect()
		if status, body := postJSON(t, f.coord.URL+"/api/recovery/declare", nil); status != 201 {
			t.Fatalf("declare: %d %s", status, body)
		}
		for _, id := range []string{"peer-1", "peer-2", "peer-3"} {
			if status, body := postJSON(t, f.coord.URL+"/api/recovery/vote/"+id, nil); status != 200 {
				t.Fatalf("vote %s: %d %s", id, status, body)
			}
		}
		if status, body := postJSON(t, f.coord.URL+"/api/credentials", validCredentialRequest); status != 200 {
			t.Fatalf("control credential: %d %s", status, body)
		}
		f.revoke("peer-3")
		if status, _ := postJSON(t, f.coord.URL+"/api/credentials", validCredentialRequest); status != http.StatusForbidden {
			t.Fatalf("credential on invalidated capsule: status %d, want 403", status)
		}
		if n := len(f.events("CAPSULE_TRUST_INVALIDATED")); n != 1 {
			t.Fatalf("CAPSULE_TRUST_INVALIDATED recorded %d times", n)
		}
	})
}

// F2 (coordinator side): the coordinator will not propose an epoch longer
// than the 10-minute maximum, so it never asks peers to sign one.
func TestCoordinatorRefusesOverlongEpochTTL(t *testing.T) {
	f := newTrustFixture(t)
	f.collect()
	f.s.mu.Lock()
	f.s.cfg.EpochTTL = 10*time.Minute + time.Second
	f.s.mu.Unlock()
	if status, body := postJSON(t, f.coord.URL+"/api/recovery/declare", nil); status != http.StatusConflict || !strings.Contains(string(body), "epoch TTL") {
		t.Fatalf("overlong TTL declare: %d %s", status, body)
	}
	f.s.mu.Lock()
	f.s.cfg.EpochTTL = 10 * time.Minute
	f.s.mu.Unlock()
	if status, body := postJSON(t, f.coord.URL+"/api/recovery/declare", nil); status != 201 {
		t.Fatalf("10-minute TTL declare: %d %s", status, body)
	}
}
