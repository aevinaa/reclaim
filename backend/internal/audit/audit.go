// Package audit implements the canonical, domain-separated, hash-chained audit
// log and its verification against peer-anchored checkpoints (ARCHITECTURE_V2 §11).
package audit

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/phoenixmesh/phoenixmesh/internal/canon"
	"github.com/phoenixmesh/phoenixmesh/internal/ea"
	"github.com/phoenixmesh/phoenixmesh/internal/proto"
	"github.com/phoenixmesh/phoenixmesh/internal/sig"
)

const (
	GenesisHash        = "0000000000000000000000000000000000000000000000000000000000000000"
	CheckpointEvery    = 25
	CheckpointInterval = 10 * time.Second
	MaxEvents          = 100_000
)

type Event struct {
	Seq       int64           `json:"seq"`
	Time      string          `json:"time"`
	Type      string          `json:"type"`
	Actor     string          `json:"actor"`
	Simulated bool            `json:"simulated"`
	Payload   json.RawMessage `json:"payload"`
	PrevHash  string          `json:"prev_hash"`
	Hash      string          `json:"hash"`
	Signature string          `json:"signature"`
}

type body struct {
	Seq       int64           `json:"seq"`
	Time      string          `json:"time"`
	Type      string          `json:"type"`
	Actor     string          `json:"actor"`
	Simulated bool            `json:"simulated"`
	Payload   json.RawMessage `json:"payload"`
	PrevHash  string          `json:"prev_hash"`
}

// EventHash = SHA-256("reclaim/v2/audit-event\n" || canonical(event without hash/signature)).
func EventHash(e Event) (string, error) {
	c, err := canon.Marshal(body{Seq: e.Seq, Time: e.Time, Type: e.Type, Actor: e.Actor, Simulated: e.Simulated, Payload: e.Payload, PrevHash: e.PrevHash})
	if err != nil {
		return "", err
	}
	h := sha256.Sum256(append([]byte(string(sig.AuditEvent)+"\n"), c...))
	return fmt.Sprintf("%x", h[:]), nil
}

// signedHash is what the audit key signs: the domain-separated hash string.
type signedHash struct {
	Hash string `json:"hash"`
}

// Build creates the next event after prev (nil for the first event).
func Build(key ed25519.PrivateKey, prev *Event, typ, actor string, simulated bool, payload any, now time.Time) (Event, error) {
	p, err := canon.Marshal(payload)
	if err != nil {
		return Event{}, err
	}
	e := Event{Seq: 1, Time: proto.FormatTime(now), Type: typ, Actor: actor, Simulated: simulated, Payload: p, PrevHash: GenesisHash}
	if prev != nil {
		e.Seq = prev.Seq + 1
		e.PrevHash = prev.Hash
	}
	if e.Hash, err = EventHash(e); err != nil {
		return Event{}, err
	}
	if e.Signature, err = sig.Sign(key, sig.AuditSig, signedHash{Hash: e.Hash}); err != nil {
		return Event{}, err
	}
	return e, nil
}

const (
	Valid      = "VALID"
	Invalid    = "INVALID"
	Unverified = "UNVERIFIED"
)

// AnchoredCheckpoint is a checkpoint plus the peer countersignatures collected for it.
type AnchoredCheckpoint struct {
	Checkpoint proto.Checkpoint            `json:"checkpoint"`
	Sigs       []proto.SignedCheckpointSig `json:"sigs"`
}

type Result struct {
	Status         string   `json:"status"`
	Reasons        []string `json:"reasons"`
	Events         int      `json:"events"`
	AnchoredSeq    int64    `json:"anchored_seq"`
	AnchoredBy     []string `json:"anchored_by"`
	UnanchoredTail int64    `json:"unanchored_tail"`
}

// AnchorSigners verifies countersignatures on a checkpoint against the manifest.
func AnchorSigners(b *ea.Bundle, a AnchoredCheckpoint) []string {
	ch := a.Checkpoint.Hash()
	set := map[string]bool{}
	for _, s := range a.Sigs {
		c := s.Sig
		if c.CheckpointHash != ch || c.Seq != a.Checkpoint.Seq || c.HeadHash != a.Checkpoint.HeadHash {
			continue
		}
		pub, _, err := b.Manifest.ActiveKey(c.PeerID)
		if err != nil {
			continue
		}
		if sig.Verify(pub, sig.PeerCheckpoint, c, s.Signature) == nil {
			set[c.PeerID] = true
		}
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Verify checks the whole chain against the audit key and the strongest peer-anchored
// checkpoint. Any linkage/hash/signature error, or a chain that does not reach an
// anchored checkpoint, is INVALID. No anchor available, or events past the anchor,
// is UNVERIFIED. Only a fully anchored chain is VALID.
func Verify(events []Event, auditPub ed25519.PublicKey, b *ea.Bundle, anchors []AnchoredCheckpoint) Result {
	r := Result{Events: len(events)}
	prev := GenesisHash
	byseq := map[int64]string{}
	for i, e := range events {
		if e.Seq != int64(i+1) {
			r.Status, r.Reasons = Invalid, append(r.Reasons, fmt.Sprintf("sequence gap at index %d (seq %d)", i, e.Seq))
			return r
		}
		if e.PrevHash != prev {
			r.Status, r.Reasons = Invalid, append(r.Reasons, fmt.Sprintf("broken link at seq %d", e.Seq))
			return r
		}
		h, err := EventHash(e)
		if err != nil || h != e.Hash {
			r.Status, r.Reasons = Invalid, append(r.Reasons, fmt.Sprintf("hash mismatch at seq %d", e.Seq))
			return r
		}
		if sig.Verify(auditPub, sig.AuditSig, signedHash{Hash: e.Hash}, e.Signature) != nil {
			r.Status, r.Reasons = Invalid, append(r.Reasons, fmt.Sprintf("bad signature at seq %d", e.Seq))
			return r
		}
		prev = e.Hash
		byseq[e.Seq] = e.Hash
	}
	var best *AnchoredCheckpoint
	var bestSigners []string
	for i := range anchors {
		s := AnchorSigners(b, anchors[i])
		if len(s) < ea.Threshold {
			continue
		}
		if best == nil || anchors[i].Checkpoint.Seq > best.Checkpoint.Seq {
			best, bestSigners = &anchors[i], s
		}
	}
	if best == nil {
		r.Status = Unverified
		r.Reasons = append(r.Reasons, "no checkpoint countersigned by 3 peers could be obtained")
		return r
	}
	cp := best.Checkpoint
	got, ok := byseq[cp.Seq]
	if !ok {
		r.Status, r.Reasons = Invalid, append(r.Reasons, fmt.Sprintf("chain ends at seq %d but peers anchored seq %d (truncation)", len(events), cp.Seq))
		return r
	}
	if got != cp.HeadHash {
		r.Status, r.Reasons = Invalid, append(r.Reasons, fmt.Sprintf("event %d differs from the peer-anchored head (rewrite)", cp.Seq))
		return r
	}
	r.AnchoredSeq, r.AnchoredBy = cp.Seq, bestSigners
	r.UnanchoredTail = int64(len(events)) - cp.Seq
	if r.UnanchoredTail > 0 {
		r.Status = Unverified
		r.Reasons = append(r.Reasons, fmt.Sprintf("%d event(s) after the last anchored checkpoint are not yet covered", r.UnanchoredTail))
		return r
	}
	r.Status = Valid
	return r
}

// VerifySegment checks that events extend a previously stored checkpoint up to head (used by peers).
func VerifySegment(prevHead string, prevSeq int64, segment []Event, auditPub ed25519.PublicKey) (string, int64, error) {
	head, seq := prevHead, prevSeq
	if head == "" {
		head = GenesisHash
	}
	for _, e := range segment {
		if e.Seq != seq+1 || e.PrevHash != head {
			return "", 0, fmt.Errorf("segment does not extend stored checkpoint at seq %d", seq)
		}
		h, err := EventHash(e)
		if err != nil || h != e.Hash {
			return "", 0, fmt.Errorf("segment hash mismatch at seq %d", e.Seq)
		}
		if sig.Verify(auditPub, sig.AuditSig, signedHash{Hash: e.Hash}, e.Signature) != nil {
			return "", 0, errors.New("segment signature invalid")
		}
		head, seq = e.Hash, e.Seq
	}
	return head, seq, nil
}

// Export is the downloadable audit bundle consumed by `reclaim audit verify`.
type Export struct {
	Events      []Event              `json:"events"`
	Checkpoints []AnchoredCheckpoint `json:"checkpoints"`
	ExportedAt  string               `json:"exported_at"`
}
