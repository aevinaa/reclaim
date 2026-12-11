// Package gossip defines the signed gossip envelope and its verification
// (ARCHITECTURE_V2 §8.1). Transport-independent: internal/mesh carries it over
// libp2p GossipSub; tests carry it over an in-memory bus with the same checks.
package gossip

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/phoenixmesh/phoenixmesh/internal/ea"
	"github.com/phoenixmesh/phoenixmesh/internal/proto"
	"github.com/phoenixmesh/phoenixmesh/internal/sig"
)

const (
	MaxMessage = 32 << 10
	MaxSkew    = 30 * time.Second
)

// Message types (§8.1).
const (
	ProposalSeen       = "PROPOSAL_SEEN"
	VoteCast           = "VOTE_CAST"
	Conflict           = "CONFLICT"
	EquivocationProof  = "EQUIVOCATION_PROOF"
	EpochRevocation    = "EPOCH_REVOCATION"
	PeerRevocationVote = "PEER_REVOCATION_VOTE"
	RevocationAck      = "REVOCATION_ACK"
	RevocationDigest   = "REVOCATION_DIGEST"
	RevocationFetch    = "REVOCATION_FETCH"
	RevocationItems    = "REVOCATION_ITEMS"
	IssuerCompromise   = "ISSUER_COMPROMISE"
	ManifestSeen       = "MANIFEST_SEEN"
	CheckpointSig      = "CHECKPOINT_SIG"
	Heartbeat          = "HEARTBEAT"
)

type Envelope struct {
	Type              string          `json:"type"`
	Sender            string          `json:"sender"`
	Seq               int64           `json:"seq"`
	SentAt            string          `json:"sent_at"`
	Nonce             string          `json:"nonce"`
	MembershipVersion int64           `json:"membership_version"`
	Body              json.RawMessage `json:"body"`
	Signature         string          `json:"signature,omitempty"`
}

func (e Envelope) unsigned() Envelope { e.Signature = ""; return e }

// New builds and signs an envelope.
func New(key ed25519.PrivateKey, sender, msgType string, seq int64, membershipVersion int64, body any, now time.Time) (Envelope, []byte, error) {
	raw, err := json.Marshal(body)
	if err != nil {
		return Envelope{}, nil, err
	}
	n := make([]byte, 16)
	_, _ = rand.Read(n)
	e := Envelope{Type: msgType, Sender: sender, Seq: seq, SentAt: proto.FormatTime(now), Nonce: hex.EncodeToString(n),
		MembershipVersion: membershipVersion, Body: raw}
	if e.Signature, err = sig.Sign(key, sig.Gossip(msgType), e.unsigned()); err != nil {
		return Envelope{}, nil, err
	}
	data, err := json.Marshal(e)
	if err != nil {
		return Envelope{}, nil, err
	}
	if len(data) > MaxMessage {
		return Envelope{}, nil, fmt.Errorf("gossip: %s message is %d bytes (max %d)", msgType, len(data), MaxMessage)
	}
	return e, data, nil
}

// Verify checks signature, sender membership and time window. Nonce and seq replay
// checks are stateful and done by the receiver (Replay).
func Verify(b *ea.Bundle, e Envelope, now time.Time) error {
	if e.Type == "" || e.Sender == "" || e.Nonce == "" {
		return errors.New("gossip: missing type, sender or nonce")
	}
	pub, _, err := b.Manifest.ActiveKey(e.Sender)
	if err != nil {
		return fmt.Errorf("gossip: %w", err)
	}
	if err := sig.Verify(pub, sig.Gossip(e.Type), e.unsigned(), e.Signature); err != nil {
		return fmt.Errorf("gossip: %w", err)
	}
	t, err := proto.ParseTime(e.SentAt)
	if err != nil {
		return errors.New("gossip: bad sent_at")
	}
	if d := now.Sub(t); d > MaxSkew || d < -MaxSkew {
		return errors.New("gossip: stale or future message")
	}
	return nil
}

// Replay tracks nonces and per-sender seq numbers. Seq values are send-time
// nanoseconds, so a message is a replay if its nonce or (sender, seq) was already
// seen, or its seq is more than ReorderWindow below the sender's high-water mark
// (persisted across restarts). Messages may arrive out of order (GossipSub does not
// order them); within the window they are accepted. Together with the ±30 s
// sent_at check this rejects every replay without dropping reordered messages.
type Replay struct {
	nonces map[string]time.Time
	seqs   map[string]time.Time
	marks  map[string]int64
}

const ReorderWindow = 2 * MaxSkew

func NewReplay(marks map[string]int64) *Replay {
	if marks == nil {
		marks = map[string]int64{}
	}
	return &Replay{nonces: map[string]time.Time{}, seqs: map[string]time.Time{}, marks: marks}
}

// Accept returns false for a replayed message.
func (r *Replay) Accept(e Envelope, now time.Time) bool {
	key := fmt.Sprintf("%s|%d", e.Sender, e.Seq)
	if _, dup := r.nonces[e.Nonce]; dup {
		return false
	}
	if _, dup := r.seqs[key]; dup {
		return false
	}
	if e.Seq <= r.marks[e.Sender]-int64(ReorderWindow) {
		return false
	}
	r.nonces[e.Nonce] = now
	r.seqs[key] = now
	if e.Seq > r.marks[e.Sender] {
		r.marks[e.Sender] = e.Seq
	}
	if len(r.nonces) > 4096 {
		for k, t := range r.nonces {
			if now.Sub(t) > ReorderWindow {
				delete(r.nonces, k)
			}
		}
		for k, t := range r.seqs {
			if now.Sub(t) > ReorderWindow {
				delete(r.seqs, k)
			}
		}
	}
	return true
}

func (r *Replay) Marks() map[string]int64 {
	out := make(map[string]int64, len(r.marks))
	for k, v := range r.marks {
		out[k] = v
	}
	return out
}

// Transport is implemented by internal/mesh (libp2p) and by in-memory test buses.
type Transport interface {
	Publish(data []byte) error
	SetMuted(bool)
}
