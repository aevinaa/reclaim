package coordinator

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/phoenixmesh/phoenixmesh/internal/httpx"
	phoenixcrypto "github.com/phoenixmesh/phoenixmesh/phoenix/crypto"
	"github.com/phoenixmesh/phoenixmesh/phoenix/domain"
	"github.com/phoenixmesh/phoenixmesh/phoenix/peer"
	"github.com/phoenixmesh/phoenixmesh/phoenix/protocol"
)

type TrustEvidence struct {
	PeerID           string                 `json:"peer_id"`
	Verdict          string                 `json:"verdict"`
	Reason           string                 `json:"reason"`
	IdentityVerified bool                   `json:"identity_verified"`
	CheckedAt        time.Time              `json:"checked_at"`
	LatencyMS        int64                  `json:"latency_ms"`
	ProofHash        string                 `json:"proof_hash"`
	Statements       []domain.SignedMessage `json:"statements,omitempty"`
}

type Automation struct {
	Enabled    bool      `json:"enabled"`
	Selected   []string  `json:"selected_signers"`
	Switches   int       `json:"switches"`
	LastSwitch time.Time `json:"last_switch"`
	Reason     string    `json:"reason"`
}

// validateChallenge only attributes wrongdoing when BOTH contradictory
// statements are signed by the expected member for THIS random challenge.
func (s *State) validateChallenge(id, nonce string, out peer.ChallengeResponse) (bool, error) {
	if len(out.Statements) < 1 || len(out.Statements) > 2 {
		return false, errors.New("expected one or two signed statements")
	}
	guard := protocol.NewReplayGuard(10 * time.Second)
	claims := []peer.ChallengeClaim{}
	for _, msg := range out.Statements {
		if msg.SenderPeerID != id || msg.Type != "IDENTITY_PROOF" {
			return false, errors.New("identity or proof type mismatch")
		}
		if err := guard.Validate(msg, s.memberKeys[id], time.Now()); err != nil {
			return false, err
		}
		var claim peer.ChallengeClaim
		if json.Unmarshal(msg.Payload, &claim) != nil || claim.Challenge != nonce {
			return false, errors.New("challenge mismatch")
		}
		claims = append(claims, claim)
	}
	if len(claims) == 2 && claims[0].Statement != claims[1].Statement {
		return true, nil
	}
	if claims[0].Statement != "READY" {
		return false, errors.New("peer did not attest readiness")
	}
	return false, nil
}

func (s *State) probePeer(ctx context.Context, id, url string) TrustEvidence {
	start := time.Now()
	e := TrustEvidence{PeerID: id, Verdict: "UNREACHABLE", Reason: "No fresh identity proof; outage does not prove compromise", CheckedAt: start.UTC()}
	nonce := phoenixcrypto.Nonce()
	b, _ := json.Marshal(map[string]string{"challenge": nonce})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url+"/internal/challenge", bytes.NewReader(b))
	if err != nil {
		return e
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.client.Do(req)
	if err != nil {
		return e
	}
	defer resp.Body.Close()
	e.LatencyMS = time.Since(start).Milliseconds()
	if resp.StatusCode != 200 {
		return e
	}
	var out peer.ChallengeResponse
	if json.NewDecoder(io.LimitReader(resp.Body, 32<<10)).Decode(&out) != nil {
		e.Reason = "Malformed challenge response"
		return e
	}
	bad, err := s.validateChallenge(id, nonce, out)
	if err != nil {
		e.Verdict = "UNVERIFIED"
		e.Reason = "Proof rejected: " + err.Error()
		return e
	}
	e.IdentityVerified = true
	e.Statements = out.Statements
	proof, _ := json.Marshal(out)
	e.ProofHash = phoenixcrypto.Hash(proof)
	e.Verdict, e.Reason = "ELIGIBLE", "Registered Ed25519 key answered a fresh challenge; no observed equivocation"
	if bad {
		e.Verdict, e.Reason = "EQUIVOCATION", "Two conflicting statements signed by the same registered key for the same challenge"
	}
	return e
}

func (s *State) applyEvidenceLocked(e TrustEvidence) {
	p := s.peers[e.PeerID]
	if p.Status == domain.PeerQuarantined || p.Status == domain.PeerRevoked {
		return
	}
	old := p.Status
	s.trust[e.PeerID] = e
	switch e.Verdict {
	case "EQUIVOCATION":
		p.Status = domain.PeerQuarantined
		s.append("PEER_QUARANTINED", e.PeerID, map[string]any{"reason": e.Reason, "proof_hash": e.ProofHash, "statements": e.Statements})
		// A compromised authorized signer invalidates the entire epoch. A new
		// issuer and fresh independent signatures are needed to recover.
		if s.epoch != nil && s.epoch.AuthorizationSignatures[e.PeerID] != "" {
			s.epoch.Status, s.epoch.RevocationState = domain.EpochRevoked, "SIGNER_QUARANTINED"
			s.issuerPrivate = nil
			s.append("EPOCH_REVOKED", "trust-policy", map[string]any{"reason": "authorized signer quarantined", "peer_id": e.PeerID})
		}
	case "ELIGIBLE":
		p.Status, p.LastHeartbeat = domain.PeerVerified, time.Now().UTC()
	default:
		p.Status = domain.PeerOffline
	}
	s.peers[p.ID] = p
	if old != p.Status && e.Verdict != "EQUIVOCATION" {
		s.append("PEER_TRUST_CHANGED", p.ID, map[string]any{"from": old, "to": p.Status, "reason": e.Reason})
	}
	if p.Status == domain.PeerQuarantined {
		// A quarantined witness stops counting toward the capsule immediately.
		s.recomputeCapsuleTrustLocked()
	}
}

func (s *State) selectSignersLocked() {
	eligible := []string{}
	for id, p := range s.peers {
		if p.Status == domain.PeerVerified && time.Since(p.LastHeartbeat) < 8*time.Second {
			eligible = append(eligible, id)
		}
	}
	sort.Strings(eligible)
	if len(eligible) > s.cfg.Threshold {
		eligible = eligible[:s.cfg.Threshold]
	}
	if strings.Join(eligible, ",") != strings.Join(s.automation.Selected, ",") {
		previous := s.automation.Selected
		s.automation.Selected = eligible
		if len(previous) > 0 {
			s.automation.Switches++
		}
		s.automation.LastSwitch = time.Now().UTC()
		s.automation.Reason = "Selected eligible registered identities using fresh verified evidence"
		s.append("SIGNER_SET_CHANGED", "trust-policy", map[string]any{"previous": previous, "selected": eligible, "threshold": s.cfg.Threshold, "reason": s.automation.Reason})
	}
}

func (s *State) monitor(ctx context.Context) {
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		results := make(chan TrustEvidence, len(s.cfg.PeerURLs))
		for id, url := range s.cfg.PeerURLs {
			go func(id, url string) { results <- s.probePeer(ctx, id, url) }(id, url)
		}
		for range s.cfg.PeerURLs {
			e := <-results
			s.mu.Lock()
			s.applyEvidenceLocked(e)
			s.mu.Unlock()
		}
		s.mu.Lock()
		s.refreshLocked()
		s.selectSignersLocked()
		s.mu.Unlock()
		s.autoRecover(ctx)
	}
}

func (s *State) autoRecover(ctx context.Context) {
	s.mu.Lock()
	s.recomputeCapsuleTrustLocked()
	if !s.automation.Enabled || s.iamStatus != "COMPROMISED" || s.capsule.Status != capsuleKnownGood || s.activePeersLocked() < s.cfg.Threshold {
		s.mu.Unlock()
		return
	}
	if s.epoch != nil && s.epoch.RevocationState == "BURNED" {
		s.mu.Unlock()
		return
	}
	if s.epoch == nil || s.epoch.Status == domain.EpochRevoked || s.epoch.Status == domain.EpochExpired || s.epoch.Status == domain.EpochFailed {
		if err := s.declareLocked("autopilot"); err != nil {
			s.mu.Unlock()
			return
		}
	}
	voting := s.epoch.Status == domain.EpochVoting
	ids := append([]string{}, s.automation.Selected...)
	s.mu.Unlock()
	if !voting {
		return
	}
	for _, id := range ids {
		_, _ = s.collectVote(ctx, id)
	}
}

func (s *State) autonomy(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.automation.Enabled = !s.automation.Enabled
	enabled := s.automation.Enabled
	s.append("AUTOMATION_CHANGED", "operator", map[string]any{"enabled": enabled})
	s.mu.Unlock()
	httpx.JSON(w, 200, map[string]any{"enabled": enabled, "message": fmt.Sprintf("Automatic recovery: %t", enabled)})
}

func (s *State) attackPeer(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("peerID")
	url, ok := s.cfg.PeerURLs[id]
	if !ok {
		httpx.Error(w, 404, errors.New("unknown peer"))
		return
	}
	if err := post(s.client, url+"/lab/equivocate"); err != nil {
		httpx.Error(w, 502, err)
		return
	}
	s.mu.Lock()
	s.append("LAB_FAULT_STARTED", "operator", map[string]any{"peer_id": id, "fault": "signed equivocation", "reason": "target process will produce contradictory signed challenge responses"})
	s.mu.Unlock()
	httpx.JSON(w, 200, map[string]any{"message": "Fault activated in " + id + "; monitor will independently verify evidence"})
}
