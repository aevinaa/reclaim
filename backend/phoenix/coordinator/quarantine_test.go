package coordinator

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/phoenixmesh/phoenixmesh/phoenix/audit"
	"github.com/phoenixmesh/phoenixmesh/phoenix/domain"
	"github.com/phoenixmesh/phoenixmesh/phoenix/peer"
)

func okServer(t *testing.T) *httptest.Server {
	t.Helper()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }))
	t.Cleanup(ts.Close)
	return ts
}

func peerStatus(s *State, id string) domain.PeerStatus {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.peers[id].Status
}

func eventsOf(s *State, kind string) []domain.AuditEvent {
	out := []domain.AuditEvent{}
	for _, e := range s.chain.Events() {
		if e.EventType == kind {
			out = append(out, e)
		}
	}
	return out
}

// Regression F3: coordinator kill/restore controls and a later successful
// identity challenge must not lift quarantine; only the explicit demo reset
// may, and it must audit doing so and leave no stale recovery state behind.
func TestCoordinatorFaultControlsPreserveQuarantineUntilReset(t *testing.T) {
	t.Setenv("PHOENIX_LAB", "true")
	urls := map[string]string{}
	for id, seed := range testSeeds {
		ts := httptest.NewServer(peer.New(id, "unused", seed).Handler())
		t.Cleanup(ts.Close)
		urls[id] = ts.URL
	}
	stub := okServer(t) // normal-iam and payment-api admin endpoints used by reset
	s := New(Config{PeerURLs: urls, Threshold: 3, RequireChallenges: true, IAMURL: stub.URL, PaymentURL: stub.URL})
	coord := httptest.NewServer(s.Handler())
	t.Cleanup(coord.Close)
	ctx := context.Background()
	probe := func(id string) TrustEvidence {
		e := s.probePeer(ctx, id, urls[id])
		s.mu.Lock()
		s.applyEvidenceLocked(e)
		s.mu.Unlock()
		return e
	}
	action := func(name string) {
		t.Helper()
		if status, body := postJSON(t, coord.URL+"/api/actions/"+name, nil); status != 200 {
			t.Fatalf("%s: %d %s", name, status, body)
		}
	}
	for id := range urls {
		if e := probe(id); e.Verdict != "ELIGIBLE" {
			t.Fatalf("%s initial verdict %s", id, e.Verdict)
		}
	}
	// An active epoch with an issuer key, so the reset path has state to clear.
	witnessCapsule(t, s)
	if status, body := postJSON(t, coord.URL+"/api/recovery/declare", nil); status != 201 {
		t.Fatalf("declare: %d %s", status, body)
	}
	for _, id := range []string{"peer-1", "peer-2", "peer-3"} {
		if status, body := postJSON(t, coord.URL+"/api/recovery/vote/"+id, nil); status != 200 {
			t.Fatalf("vote %s: %d %s", id, status, body)
		}
	}

	// 1. Quarantine peer-5 (not an epoch signer, so the epoch stays ACTIVE).
	if err := post(s.client, urls["peer-5"]+"/lab/equivocate"); err != nil {
		t.Fatal(err)
	}
	if e := probe("peer-5"); e.Verdict != "EQUIVOCATION" || peerStatus(s, "peer-5") != domain.PeerQuarantined {
		t.Fatalf("peer-5 not quarantined: %+v", e)
	}

	// 2 and 3. Coordinator kill-peer and restore-peer (both target peer-5).
	action("kill-peer")
	if got := peerStatus(s, "peer-5"); got != domain.PeerQuarantined {
		t.Fatalf("kill-peer changed quarantine to %s", got)
	}
	action("restore-peer")
	if got := peerStatus(s, "peer-5"); got != domain.PeerQuarantined {
		t.Fatalf("restore-peer changed quarantine to %s", got)
	}
	restored := eventsOf(s, "PEER_RESTORED")
	if len(restored) != 1 || restored[0].Payload["trust_status_preserved"] != string(domain.PeerQuarantined) {
		t.Fatalf("restore did not record preserved quarantine: %+v", restored)
	}

	// 4. restore-peer cleared the peer-side fault, so a fresh challenge now
	// succeeds with a valid signature from the registered key.
	e := probe("peer-5")
	if e.Verdict != "ELIGIBLE" || !e.IdentityVerified {
		t.Fatalf("expected a successful identity challenge, got %+v", e)
	}

	// 5. Still quarantined, and excluded from signer selection even when it
	// would otherwise fill the third signer slot.
	if got := peerStatus(s, "peer-5"); got != domain.PeerQuarantined {
		t.Fatalf("successful challenge changed quarantine to %s", got)
	}
	s.mu.Lock()
	for _, id := range []string{"peer-2", "peer-3"} {
		s.applyEvidenceLocked(TrustEvidence{PeerID: id, Verdict: "UNREACHABLE"})
	}
	s.refreshLocked()
	s.selectSignersLocked()
	selected := append([]string(nil), s.automation.Selected...)
	s.mu.Unlock()
	if strings.Join(selected, ",") != "peer-1,peer-4" {
		t.Fatalf("selected signers %v, want [peer-1 peer-4]", selected)
	}
	if got := peerStatus(s, "peer-5"); got != domain.PeerQuarantined {
		t.Fatalf("refresh or selection changed quarantine to %s", got)
	}

	// 6. Explicit demo reset clears quarantine and audits it.
	action("reset")
	if got := peerStatus(s, "peer-5"); got != domain.PeerOffline {
		t.Fatalf("after reset peer-5 is %s, want OFFLINE", got)
	}
	cleared := eventsOf(s, "PEER_QUARANTINE_CLEARED")
	if len(cleared) != 1 || cleared[0].Payload["peer_id"] != "peer-5" || cleared[0].Payload["previous_status"] != string(domain.PeerQuarantined) || cleared[0].Actor != "demo-operator" {
		t.Fatalf("quarantine clearing not audited correctly: %+v", cleared)
	}
	resets := eventsOf(s, "DEMO_RESET")
	if len(resets) != 1 || resets[0].Sequence <= cleared[0].Sequence {
		t.Fatalf("DEMO_RESET missing or recorded before quarantine clearing: %+v", resets)
	}
	if ids, ok := resets[0].Payload["quarantine_cleared"].([]string); !ok || strings.Join(ids, ",") != "peer-5" {
		t.Fatalf("DEMO_RESET payload %v", resets[0].Payload)
	}
	if err := audit.Verify(s.chain.Events(), s.auditPublic); err != nil {
		t.Fatalf("audit chain invalid after reset: %v", err)
	}
	s.mu.RLock()
	stale := s.epoch != nil || s.collector != nil || s.issuerPrivate != nil || s.authorizationHash != "" || s.authorization.EpochID != "" || len(s.trust) != 0 || len(s.automation.Selected) != 0 || s.automation.Switches != 0
	for _, p := range s.peers {
		if p.Status != domain.PeerOffline || !p.LastHeartbeat.IsZero() {
			stale = true
		}
	}
	s.mu.RUnlock()
	if stale {
		t.Fatal("reset left stale epoch, issuer, peer, trust or automation state")
	}
	// After the reset the key can be re-verified from fresh evidence.
	if e := probe("peer-5"); e.Verdict != "ELIGIBLE" || peerStatus(s, "peer-5") != domain.PeerVerified {
		t.Fatalf("peer-5 not re-verifiable after reset: %+v", e)
	}
}

// challengeStatements asks a peer directly for a challenge response and
// returns how many signed statements it produced: one when honest, two while
// its lab equivocation fault is active.
func challengeStatements(t *testing.T, url string) int {
	t.Helper()
	status, body := postJSON(t, url+"/internal/challenge", map[string]string{"challenge": "fresh-direct-challenge-0001"})
	if status != 200 {
		t.Fatalf("challenge: %d %s", status, body)
	}
	var out peer.ChallengeResponse
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatal(err)
	}
	return len(out.Statements)
}

// Regression F3: the explicit demo reset alone, with no prior restore-peer,
// must clear both the coordinator's quarantine and the peer-side lab
// equivocation fault, so the peer re-verifies and stays verified.
func TestDemoResetDirectlyClearsQuarantineAndPeerFault(t *testing.T) {
	t.Setenv("PHOENIX_LAB", "true")
	urls := map[string]string{}
	for id, seed := range testSeeds {
		ts := httptest.NewServer(peer.New(id, "unused", seed).Handler())
		t.Cleanup(ts.Close)
		urls[id] = ts.URL
	}
	stub := okServer(t)
	s := New(Config{PeerURLs: urls, Threshold: 3, RequireChallenges: true, IAMURL: stub.URL, PaymentURL: stub.URL})
	coord := httptest.NewServer(s.Handler())
	t.Cleanup(coord.Close)
	ctx := context.Background()
	probe := func(id string) TrustEvidence {
		e := s.probePeer(ctx, id, urls[id])
		s.mu.Lock()
		s.applyEvidenceLocked(e)
		s.mu.Unlock()
		return e
	}

	// 1 and 2. Equivocation on peer-2, observed and quarantined by the coordinator.
	if err := post(s.client, urls["peer-2"]+"/lab/equivocate"); err != nil {
		t.Fatal(err)
	}
	if n := challengeStatements(t, urls["peer-2"]); n != 2 {
		t.Fatalf("lab fault not active on peer: %d statements", n)
	}
	if e := probe("peer-2"); e.Verdict != "EQUIVOCATION" || peerStatus(s, "peer-2") != domain.PeerQuarantined {
		t.Fatalf("peer-2 not quarantined: %+v", e)
	}

	// 3 and 4. No restore-peer: invoke the explicit demo reset directly.
	if status, body := postJSON(t, coord.URL+"/api/actions/reset", nil); status != 200 {
		t.Fatalf("reset: %d %s", status, body)
	}

	// 5. Coordinator quarantine cleared and audited; peer-side fault cleared.
	if got := peerStatus(s, "peer-2"); got != domain.PeerOffline {
		t.Fatalf("after reset peer-2 is %s, want OFFLINE", got)
	}
	cleared := eventsOf(s, "PEER_QUARANTINE_CLEARED")
	if len(cleared) != 1 || cleared[0].Payload["peer_id"] != "peer-2" || cleared[0].Payload["previous_status"] != string(domain.PeerQuarantined) {
		t.Fatalf("quarantine clearing not audited: %+v", cleared)
	}
	if n := challengeStatements(t, urls["peer-2"]); n != 1 {
		t.Fatalf("peer-side equivocation fault survived reset: %d statements", n)
	}
	if err := audit.Verify(s.chain.Events(), s.auditPublic); err != nil {
		t.Fatalf("audit chain invalid after reset: %v", err)
	}

	// 6. Fresh coordinator challenges succeed and the peer stays VERIFIED
	// across repeated probes, not just the first one.
	for i := 0; i < 3; i++ {
		e := probe("peer-2")
		if e.Verdict != "ELIGIBLE" || !e.IdentityVerified {
			t.Fatalf("probe %d after reset: %+v", i+1, e)
		}
		if got := peerStatus(s, "peer-2"); got != domain.PeerVerified {
			t.Fatalf("probe %d after reset: peer-2 is %s, want VERIFIED", i+1, got)
		}
	}
	if n := len(eventsOf(s, "PEER_QUARANTINED")); n != 1 {
		t.Fatalf("peer-2 re-quarantined after reset: %d quarantine events", n)
	}
}

// Regression F3: if any peer cannot be reached during reset, the reset is
// reported as failed (502) and the coordinator keeps the quarantine: nothing
// is cleared or recorded as cleared.
func TestDemoResetFailureKeepsQuarantine(t *testing.T) {
	t.Setenv("PHOENIX_LAB", "true")
	urls := map[string]string{}
	for id, seed := range testSeeds {
		ts := httptest.NewServer(peer.New(id, "unused", seed).Handler())
		t.Cleanup(ts.Close)
		urls[id] = ts.URL
	}
	stub := okServer(t)
	s := New(Config{PeerURLs: urls, Threshold: 3, RequireChallenges: true, IAMURL: stub.URL, PaymentURL: stub.URL})
	coord := httptest.NewServer(s.Handler())
	t.Cleanup(coord.Close)
	if err := post(s.client, urls["peer-2"]+"/lab/equivocate"); err != nil {
		t.Fatal(err)
	}
	e := s.probePeer(context.Background(), "peer-2", urls["peer-2"])
	s.mu.Lock()
	s.applyEvidenceLocked(e)
	s.mu.Unlock()
	if peerStatus(s, "peer-2") != domain.PeerQuarantined {
		t.Fatalf("peer-2 not quarantined: %+v", e)
	}
	// peer-4's admin endpoint now fails.
	failing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
	}))
	t.Cleanup(failing.Close)
	s.cfg.PeerURLs["peer-4"] = failing.URL
	if status, body := postJSON(t, coord.URL+"/api/actions/reset", nil); status != http.StatusBadGateway {
		t.Fatalf("reset with unreachable peer: %d %s, want 502", status, body)
	}
	if got := peerStatus(s, "peer-2"); got != domain.PeerQuarantined {
		t.Fatalf("failed reset changed quarantine to %s", got)
	}
	if n := len(eventsOf(s, "PEER_QUARANTINE_CLEARED")) + len(eventsOf(s, "DEMO_RESET")); n != 0 {
		t.Fatalf("failed reset recorded %d clearing/reset events", n)
	}
}

// Regression F3: REVOKED is preserved by reachability toggles and by fresh
// evidence, and cleared (with an audit record) only by the demo reset.
func TestSetPeerOnlinePreservesRevokedStatus(t *testing.T) {
	target := okServer(t)
	s := New(Config{PeerURLs: map[string]string{"peer-5": target.URL}, Threshold: 3, IAMURL: target.URL, PaymentURL: target.URL})
	p := s.peers["peer-5"]
	p.Status = domain.PeerRevoked
	s.peers["peer-5"] = p
	for _, online := range []bool{false, true} {
		if err := s.setPeerOnline("peer-5", online); err != nil {
			t.Fatal(err)
		}
		if got := peerStatus(s, "peer-5"); got != domain.PeerRevoked {
			t.Fatalf("setPeerOnline(%t) changed REVOKED to %s", online, got)
		}
	}
	s.mu.Lock()
	s.applyEvidenceLocked(TrustEvidence{PeerID: "peer-5", Verdict: "ELIGIBLE", IdentityVerified: true})
	s.mu.Unlock()
	if got := peerStatus(s, "peer-5"); got != domain.PeerRevoked {
		t.Fatalf("fresh evidence changed REVOKED to %s", got)
	}
	coord := httptest.NewServer(s.Handler())
	t.Cleanup(coord.Close)
	if status, body := postJSON(t, coord.URL+"/api/actions/reset", nil); status != 200 {
		t.Fatalf("reset: %d %s", status, body)
	}
	cleared := eventsOf(s, "PEER_QUARANTINE_CLEARED")
	if len(cleared) != 1 || cleared[0].Payload["previous_status"] != string(domain.PeerRevoked) {
		t.Fatalf("revocation clearing not audited: %+v", cleared)
	}
	if got := peerStatus(s, "peer-5"); got != domain.PeerOffline {
		t.Fatalf("after reset peer-5 is %s, want OFFLINE", got)
	}
}
