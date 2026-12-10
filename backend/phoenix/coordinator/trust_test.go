package coordinator

import (
	"context"
	"net/http/httptest"
	"testing"
	"time"

	phoenixcrypto "github.com/phoenixmesh/phoenixmesh/phoenix/crypto"
	"github.com/phoenixmesh/phoenixmesh/phoenix/domain"
	"github.com/phoenixmesh/phoenixmesh/phoenix/peer"
	"github.com/phoenixmesh/phoenixmesh/phoenix/protocol"
)

func TestChallengeCannotFramePeerOrReplay(t *testing.T) {
	s := New(Config{})
	priv, _ := phoenixcrypto.PrivateFromSeed(testSeeds["peer-1"])
	msg, _ := protocol.New("IDENTITY_PROOF", "peer-1", "", "", 1, peer.ChallengeClaim{Challenge: "fresh-challenge-123", Statement: "READY"}, priv, time.Now())
	other, _ := protocol.New("IDENTITY_PROOF", "peer-1", "", "", 2, peer.ChallengeClaim{Challenge: "fresh-challenge-123", Statement: "REFUSE"}, priv, time.Now())
	out := peer.ChallengeResponse{Statements: []domain.SignedMessage{msg, other}}
	bad, err := s.validateChallenge("peer-1", "fresh-challenge-123", out)
	if err != nil || !bad {
		t.Fatal("valid equivocation not detected", err)
	}
	if _, err = s.validateChallenge("peer-1", "different-challenge", out); err == nil {
		t.Fatal("stale proof accepted")
	}
	out.Statements[1].Signature = msg.Signature
	if bad, err = s.validateChallenge("peer-1", "fresh-challenge-123", out); err == nil || bad {
		t.Fatal("forged signature framed victim")
	}
	if _, err = s.validateChallenge("peer-2", "fresh-challenge-123", peer.ChallengeResponse{Statements: []domain.SignedMessage{msg}}); err == nil {
		t.Fatal("wrong identity accepted")
	}
}

func TestAutomaticQuarantineReplacementAndEpochRotation(t *testing.T) {
	t.Setenv("PHOENIX_LAB", "true")
	urls := map[string]string{}
	for id, seed := range testSeeds {
		ts := httptest.NewServer(peer.New(id, "unused", seed).Handler())
		defer ts.Close()
		urls[id] = ts.URL
	}
	s := New(Config{PeerURLs: urls, Threshold: 3, RequireChallenges: true, AutoRecovery: true})
	ctx := context.Background()
	for id, url := range urls {
		s.applyEvidenceLocked(s.probePeer(ctx, id, url))
	}
	s.selectSignersLocked()
	witnessCapsule(t, s)
	s.iamStatus = "COMPROMISED"
	s.autoRecover(ctx)
	if s.epoch == nil || s.epoch.Status != domain.EpochActive {
		t.Fatal("automatic quorum did not activate")
	}
	oldEpoch := s.epoch.EpochID
	if err := post(s.client, urls["peer-1"]+"/lab/equivocate"); err != nil {
		t.Fatal(err)
	}
	e := s.probePeer(ctx, "peer-1", urls["peer-1"])
	s.applyEvidenceLocked(e)
	if e.Verdict != "EQUIVOCATION" || s.peers["peer-1"].Status != domain.PeerQuarantined {
		t.Fatalf("missing quarantine: %+v", e)
	}
	if s.epoch.Status != domain.EpochRevoked || s.issuerPrivate != nil {
		t.Fatal("compromised signer retained authority")
	}
	s.selectSignersLocked()
	s.autoRecover(ctx)
	if s.epoch.EpochID == oldEpoch || s.epoch.Status != domain.EpochActive || s.epoch.AuthorizationSignatures["peer-1"] != "" || s.epoch.AuthorizationSignatures["peer-4"] == "" {
		t.Fatal("replacement signer did not authorize fresh epoch")
	}
	// The replacement can also be compromised. Revoke its epoch and elect a
	// second fresh signer set without either quarantined key.
	secondEpoch := s.epoch.EpochID
	if err := post(s.client, urls["peer-4"]+"/lab/equivocate"); err != nil {
		t.Fatal(err)
	}
	replacementEvidence := s.probePeer(ctx, "peer-4", urls["peer-4"])
	s.applyEvidenceLocked(replacementEvidence)
	if replacementEvidence.Verdict != "EQUIVOCATION" || s.peers["peer-4"].Status != domain.PeerQuarantined {
		t.Fatalf("replacement compromise was not quarantined: %+v", replacementEvidence)
	}
	if s.epoch.Status != domain.EpochRevoked || s.issuerPrivate != nil {
		t.Fatal("compromised replacement retained epoch authority")
	}
	s.selectSignersLocked()
	s.autoRecover(ctx)
	if s.epoch.EpochID == secondEpoch || s.epoch.Status != domain.EpochActive || s.epoch.AuthorizationSignatures["peer-1"] != "" || s.epoch.AuthorizationSignatures["peer-4"] != "" || s.epoch.AuthorizationSignatures["peer-5"] == "" {
		t.Fatal("second compromised peer was not replaced by a fresh independent signer set")
	}
	// Restoring a process must never silently clear quarantine.
	_ = post(s.client, urls["peer-1"]+"/admin/online")
	s.applyEvidenceLocked(s.probePeer(ctx, "peer-1", urls["peer-1"]))
	if s.peers["peer-1"].Status != domain.PeerQuarantined {
		t.Fatal("quarantine cleared without explicit reset")
	}
	for _, id := range []string{"peer-2", "peer-3"} {
		s.applyEvidenceLocked(TrustEvidence{PeerID: id, Verdict: "UNREACHABLE"})
	}
	s.refreshLocked()
	if s.securityLevel != "SAFE_MODE" {
		t.Fatal("lost quorum failed open")
	}
}
