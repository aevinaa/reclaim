package coordinator

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"sort"
	"time"

	"github.com/phoenixmesh/phoenixmesh/phoenix/domain"
)

// Capsule trust states. KNOWN_GOOD requires at least Threshold witness
// signatures from peers that are trusted now, not merely when they signed.
const (
	capsuleKnownGood         = "KNOWN_GOOD"
	capsuleWitnessQuorumLost = "WITNESS_QUORUM_LOST"
)

func peerTrusted(p domain.Peer, member bool) bool {
	return member && p.Status != domain.PeerQuarantined && p.Status != domain.PeerRevoked
}

// recomputeCapsuleTrustLocked re-evaluates the capsule against current peer
// trust. A witness whose peer is now quarantined, revoked or no longer a
// member is struck from the capsule: its historical signature is valid but no
// longer counts, and it is not silently counted again if the peer is later
// cleared (the peer must sign afresh). The capsule is KNOWN_GOOD only while
// the remaining trusted witnesses meet the threshold. Every change is audited.
func (s *State) recomputeCapsuleTrustLocked() {
	kept := s.capsule.Witnesses[:0:0]
	for _, w := range s.capsule.Witnesses {
		_, member := s.memberKeys[w.PeerID]
		p := s.peers[w.PeerID]
		if peerTrusted(p, member) {
			kept = append(kept, w)
			continue
		}
		s.append("CAPSULE_WITNESS_INVALIDATED", w.PeerID, map[string]any{"capsule_hash": s.capsule.Hash, "peer_status": string(p.Status), "reason": "witness peer no longer trusted"})
	}
	s.capsule.Witnesses = kept
	trusted := len(kept)
	switch {
	case trusted < s.cfg.Threshold && s.capsule.Status == capsuleKnownGood:
		s.capsule.Status = capsuleWitnessQuorumLost
		s.append("CAPSULE_TRUST_INVALIDATED", "trust-policy", map[string]any{"capsule_hash": s.capsule.Hash, "trusted_witnesses": trusted, "threshold": s.cfg.Threshold})
	case trusted >= s.cfg.Threshold && s.capsule.Status != capsuleKnownGood:
		event := "CAPSULE_TRUSTED"
		if s.capsule.Status == capsuleWitnessQuorumLost {
			event = "CAPSULE_REWITNESSED"
		}
		s.capsule.Status = capsuleKnownGood
		s.append(event, "quorum", map[string]any{"capsule_hash": s.capsule.Hash, "witnesses": trusted, "witness_peers": witnessIDs(kept)})
	}
}

func witnessIDs(ws []domain.WitnessSignature) []string {
	ids := make([]string, 0, len(ws))
	for _, w := range ws {
		ids = append(ids, w.PeerID)
	}
	sort.Strings(ids)
	return ids
}

// collectWitnessesOnce asks every currently trusted peer that has not yet
// witnessed the capsule to witness it, until the trusted-witness threshold is
// met. It is the only path that establishes or re-establishes KNOWN_GOOD.
// Network calls run without the lock; each result is re-checked under it.
func (s *State) collectWitnessesOnce(ctx context.Context) {
	s.mu.Lock()
	s.recomputeCapsuleTrustLocked()
	if len(s.capsule.Witnesses) >= s.cfg.Threshold {
		s.mu.Unlock()
		return
	}
	snapshot := s.capsule
	snapshot.Witnesses = nil
	witnessed := map[string]bool{}
	for _, w := range s.capsule.Witnesses {
		witnessed[w.PeerID] = true
	}
	targets := map[string]string{}
	for id, url := range s.cfg.PeerURLs {
		_, member := s.memberKeys[id]
		if !witnessed[id] && peerTrusted(s.peers[id], member) {
			targets[id] = url
		}
	}
	s.mu.Unlock()
	body, _ := json.Marshal(map[string]any{"capsule": snapshot})
	for id, url := range targets {
		if ctx.Err() != nil {
			return
		}
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, url+"/internal/witness", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		resp, err := s.client.Do(req)
		if err != nil {
			continue
		}
		var out struct {
			PeerID      string `json:"peer_id"`
			CapsuleHash string `json:"capsule_hash"`
			Signature   string `json:"signature"`
		}
		err = json.NewDecoder(resp.Body).Decode(&out)
		resp.Body.Close()
		// The peer reports the hash it computed itself; it must equal ours.
		if err != nil || resp.StatusCode != 200 || out.PeerID != id || out.CapsuleHash != snapshot.Hash || !s.witnessSignatureValid(id, snapshot.Hash, out.Signature) {
			continue
		}
		s.mu.Lock()
		_, member := s.memberKeys[id]
		if s.capsule.Hash == snapshot.Hash && peerTrusted(s.peers[id], member) && !hasWitness(s.capsule.Witnesses, id) {
			s.capsule.Witnesses = append(s.capsule.Witnesses, domain.WitnessSignature{PeerID: id, Signature: out.Signature, WitnessedAt: time.Now().UTC()})
			s.append("CAPSULE_WITNESSED", id, map[string]any{"capsule_hash": snapshot.Hash})
			s.recomputeCapsuleTrustLocked()
		}
		s.mu.Unlock()
	}
}

func hasWitness(ws []domain.WitnessSignature, id string) bool {
	for _, w := range ws {
		if w.PeerID == id {
			return true
		}
	}
	return false
}
