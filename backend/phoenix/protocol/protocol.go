package protocol

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	phoenixcrypto "github.com/phoenixmesh/phoenixmesh/phoenix/crypto"
	"github.com/phoenixmesh/phoenixmesh/phoenix/domain"
)

const Version = 1

func signedBytes(m domain.SignedMessage) []byte {
	v := struct {
		ProtocolVersion                  int `json:"protocol_version"`
		Type, SenderPeerID, MessageID    string
		Timestamp                        time.Time
		Nonce                            string
		Sequence                         uint64
		IncidentID, EpochID, PayloadHash string
	}{m.ProtocolVersion, m.Type, m.SenderPeerID, m.MessageID, m.Timestamp.UTC(), m.Nonce, m.Sequence, m.IncidentID, m.EpochID, m.PayloadHash}
	b, _ := json.Marshal(v)
	return b
}

func New(msgType, peerID, incidentID, epochID string, seq uint64, payload any, priv ed25519.PrivateKey, now time.Time) (domain.SignedMessage, error) {
	b, err := json.Marshal(payload)
	if err != nil {
		return domain.SignedMessage{}, err
	}
	m := domain.SignedMessage{ProtocolVersion: Version, Type: msgType, SenderPeerID: peerID, MessageID: phoenixcrypto.Nonce(), Timestamp: now.UTC(), Nonce: phoenixcrypto.Nonce(), Sequence: seq, IncidentID: incidentID, EpochID: epochID, PayloadHash: phoenixcrypto.Hash(b), Payload: b}
	m.Signature = phoenixcrypto.Sign(priv, signedBytes(m))
	return m, nil
}

type ReplayGuard struct {
	mu           sync.Mutex
	seen         map[string]time.Time
	lastSequence map[string]uint64
	Window       time.Duration
}

func NewReplayGuard(window time.Duration) *ReplayGuard {
	return &ReplayGuard{seen: map[string]time.Time{}, lastSequence: map[string]uint64{}, Window: window}
}
func (g *ReplayGuard) Validate(m domain.SignedMessage, pub ed25519.PublicKey, now time.Time) error {
	if m.ProtocolVersion != Version {
		return errors.New("unsupported protocol version")
	}
	if m.SenderPeerID == "" || m.MessageID == "" || m.Nonce == "" {
		return errors.New("missing signed envelope fields")
	}
	if d := now.Sub(m.Timestamp); d > g.Window || d < -g.Window {
		return errors.New("stale timestamp")
	}
	if phoenixcrypto.Hash(m.Payload) != m.PayloadHash {
		return errors.New("payload hash mismatch")
	}
	if !phoenixcrypto.Verify(pub, signedBytes(m), m.Signature) {
		return errors.New("invalid signature")
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	key := m.SenderPeerID + ":" + m.Nonce
	if _, ok := g.seen[key]; ok {
		return errors.New("replayed nonce")
	}
	if m.Sequence > 0 && m.Sequence <= g.lastSequence[m.SenderPeerID] {
		return fmt.Errorf("non-monotonic sequence")
	}
	g.seen[key] = now
	if m.Sequence > 0 {
		g.lastSequence[m.SenderPeerID] = m.Sequence
	}
	for k, t := range g.seen {
		if now.Sub(t) > g.Window*2 {
			delete(g.seen, k)
		}
	}
	return nil
}
