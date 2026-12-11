package coordinator

import (
	"encoding/json"
	"fmt"

	"github.com/phoenixmesh/phoenixmesh/internal/audit"
	"github.com/phoenixmesh/phoenixmesh/internal/lifecycle"
	"github.com/phoenixmesh/phoenixmesh/internal/proto"
)

// Incident is the coordinator's orchestration record of one declared incident
// and, if it requests recovery, its single epoch.
type Incident struct {
	ID            string                          `json:"id"`
	Declaration   proto.Signed[proto.Declaration] `json:"declaration"`
	Approval      *proto.Signed[proto.Approval]   `json:"approval,omitempty"`
	Rejection     *proto.Signed[proto.Rejection]  `json:"rejection,omitempty"`
	Status        lifecycle.Status                `json:"status"`
	EpochID       string                          `json:"epoch_id,omitempty"`
	Authorization *proto.Authorization            `json:"authorization,omitempty"`
	Votes         map[string]proto.SignedVote     `json:"votes"`
	VoteErrors    map[string]string               `json:"vote_errors"`
	History       []Transition                    `json:"history"`
	Credentials   int64                           `json:"credentials_issued"`
	Simulated     bool                            `json:"simulated"`
	CreatedAt     string                          `json:"created_at"`
}

type Transition struct {
	From   lifecycle.Status `json:"from"`
	To     lifecycle.Status `json:"to"`
	At     string           `json:"at"`
	Reason string           `json:"reason"`
}

// RevTrack follows one trust-restricting statement to the ledger and the peers
// (§9.3.2 item 6). Informational only; the ledger never relies on it.
type RevTrack struct {
	Hash      string                                `json:"hash"`
	Kind      string                                `json:"kind"` // epoch-revocation | issuer-compromise
	EpochID   string                                `json:"epoch_id,omitempty"`
	Kid       string                                `json:"kid,omitempty"`
	ER        *proto.ER                             `json:"er,omitempty"`
	Issuer    *proto.Signed[proto.IssuerCompromise] `json:"issuer_compromise,omitempty"`
	Acks      map[string]AckSeen                    `json:"acks"`
	Receipt   *proto.SignedReceipt                  `json:"receipt,omitempty"`
	CreatedAt string                                `json:"created_at"`
}

type AckSeen struct {
	Ack        proto.SignedAck `json:"ack"`
	ReceivedAt string          `json:"received_at"`
}

type state struct {
	Incidents   map[string]*Incident                      `json:"incidents"`
	Tracks      map[string]*RevTrack                      `json:"tracks"`
	Witnesses   map[string]map[string]proto.SignedWitness `json:"witnesses"`  // capsule -> peer -> witness
	Quarantine  map[string]proto.EquivocationProof        `json:"quarantine"` // peer -> proof
	Nonces      map[string]int64                          `json:"nonces"`     // assertion nonce -> expiry unix
	Events      []audit.Event                             `json:"events"`
	Checkpoints []audit.AnchoredCheckpoint                `json:"checkpoints"`
}

func newState() *state {
	return &state{Incidents: map[string]*Incident{}, Tracks: map[string]*RevTrack{}, Witnesses: map[string]map[string]proto.SignedWitness{},
		Quarantine: map[string]proto.EquivocationProof{}, Nonces: map[string]int64{}}
}

type record struct {
	K string          `json:"k"`
	D json.RawMessage `json:"d"`
}

func (s *state) apply(r record) error {
	var err error
	switch r.K {
	case "incident":
		var in Incident
		if err = json.Unmarshal(r.D, &in); err == nil {
			if in.Votes == nil {
				in.Votes = map[string]proto.SignedVote{}
			}
			if in.VoteErrors == nil {
				in.VoteErrors = map[string]string{}
			}
			s.Incidents[in.ID] = &in
		}
	case "track":
		var t RevTrack
		if err = json.Unmarshal(r.D, &t); err == nil {
			if t.Acks == nil {
				t.Acks = map[string]AckSeen{}
			}
			s.Tracks[t.Hash] = &t
		}
	case "witness":
		var w proto.SignedWitness
		if err = json.Unmarshal(r.D, &w); err == nil {
			if s.Witnesses[w.Witness.CapsuleHash] == nil {
				s.Witnesses[w.Witness.CapsuleHash] = map[string]proto.SignedWitness{}
			}
			s.Witnesses[w.Witness.CapsuleHash][w.Witness.PeerID] = w
		}
	case "quarantine":
		var p proto.EquivocationProof
		if err = json.Unmarshal(r.D, &p); err == nil {
			s.Quarantine[p.PeerID] = p
		}
	case "nonce":
		var n struct {
			N string `json:"n"`
			E int64  `json:"e"`
		}
		if err = json.Unmarshal(r.D, &n); err == nil {
			s.Nonces[n.N] = n.E
		}
	case "audit":
		var e audit.Event
		if err = json.Unmarshal(r.D, &e); err == nil {
			s.Events = append(s.Events, e)
		}
	case "checkpoint":
		var c audit.AnchoredCheckpoint
		if err = json.Unmarshal(r.D, &c); err == nil {
			replaced := false
			for i := range s.Checkpoints {
				if s.Checkpoints[i].Checkpoint.Seq == c.Checkpoint.Seq {
					s.Checkpoints[i] = c
					replaced = true
				}
			}
			if !replaced {
				s.Checkpoints = append(s.Checkpoints, c)
			}
		}
	default:
		return fmt.Errorf("coordinator state: unknown record %q", r.K)
	}
	return err
}
