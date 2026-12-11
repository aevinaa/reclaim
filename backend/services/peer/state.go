package peer

import (
	"encoding/json"
	"fmt"
	"sort"

	"github.com/phoenixmesh/phoenixmesh/internal/proto"
)

// state is everything a peer persists (ARCHITECTURE_V2 §12.2). It is
// peer-local and never taken from the coordinator.
type state struct {
	Votes       map[string]voteRec                                   `json:"votes"`       // own votes by authorization hash
	Seen        map[string]string                                    `json:"seen"`        // epoch -> first verified authorization hash (rule 2)
	Auths       map[string]proto.Authorization                       `json:"auths"`       // verified authorizations by hash
	Proposals   map[string]proto.Proposal                            `json:"proposals"`   // verified proposals by authorization hash
	OtherVotes  map[string]map[string]proto.SignedVote               `json:"other_votes"` // peer -> auth hash -> vote
	Witnessed   map[string]proto.SignedWitness                       `json:"witnessed"`   // capsule hash -> own witness
	ERs         map[string]proto.ER                                  `json:"ers"`         // revocation hash -> ER
	Acks        map[string]proto.SignedAck                           `json:"acks"`        // revocation hash -> own ack
	RevVotes    map[string]map[string]proto.SignedPeerRevocationVote `json:"rev_votes"`   // epoch|hash -> peer -> vote
	Equivs      map[string]proto.EquivocationProof                   `json:"equivs"`      // proof hash -> proof
	Quarantined map[string]string                                    `json:"quarantined"` // peer -> proof hash
	Issuer      map[string]proto.Signed[proto.IssuerCompromise]      `json:"issuer"`      // hash -> statement
	Receipts    map[string]proto.SignedReceipt                       `json:"receipts"`    // trust item hash -> ledger receipt
	Checkpoint  *storedCheckpoint                                    `json:"checkpoint"`  // last checkpoint this peer verified
	Anchors     map[string]anchor                                    `json:"anchors"`     // checkpoint hash -> sigs (own + gossip)
	Marks       map[string]int64                                     `json:"marks"`       // gossip seq high-water marks
}

type voteRec struct {
	Auth proto.Authorization `json:"auth"`
	Vote proto.SignedVote    `json:"vote"`
}

type storedCheckpoint struct {
	Checkpoint proto.Checkpoint `json:"checkpoint"`
	Hash       string           `json:"hash"`
}

type anchor struct {
	Checkpoint proto.Checkpoint            `json:"checkpoint"`
	Sigs       []proto.SignedCheckpointSig `json:"sigs"`
}

func newState() *state {
	return &state{Votes: map[string]voteRec{}, Seen: map[string]string{}, Auths: map[string]proto.Authorization{},
		Proposals: map[string]proto.Proposal{}, OtherVotes: map[string]map[string]proto.SignedVote{},
		Witnessed: map[string]proto.SignedWitness{}, ERs: map[string]proto.ER{}, Acks: map[string]proto.SignedAck{},
		RevVotes: map[string]map[string]proto.SignedPeerRevocationVote{}, Equivs: map[string]proto.EquivocationProof{},
		Quarantined: map[string]string{}, Issuer: map[string]proto.Signed[proto.IssuerCompromise]{},
		Receipts: map[string]proto.SignedReceipt{}, Anchors: map[string]anchor{}, Marks: map[string]int64{}}
}

// record is one WAL entry.
type record struct {
	K string          `json:"k"`
	D json.RawMessage `json:"d"`
}

func (s *state) apply(r record) error {
	var err error
	switch r.K {
	case "vote":
		var v voteRec
		if err = json.Unmarshal(r.D, &v); err == nil {
			s.Votes[v.Auth.Hash()] = v
		}
	case "seen":
		var p proto.Proposal
		if err = json.Unmarshal(r.D, &p); err == nil {
			h := p.Authorization.Hash()
			if _, ok := s.Seen[p.Authorization.EpochID]; !ok {
				s.Seen[p.Authorization.EpochID] = h
			}
			s.Auths[h] = p.Authorization
			s.Proposals[h] = p
		}
	case "auth":
		var a proto.Authorization
		if err = json.Unmarshal(r.D, &a); err == nil {
			s.Auths[a.Hash()] = a
		}
	case "othervote":
		var v proto.SignedVote
		if err = json.Unmarshal(r.D, &v); err == nil {
			m := s.OtherVotes[v.Vote.PeerID]
			if m == nil {
				m = map[string]proto.SignedVote{}
				s.OtherVotes[v.Vote.PeerID] = m
			}
			m[v.Vote.AuthorizationHash] = v
		}
	case "witness":
		var w proto.SignedWitness
		if err = json.Unmarshal(r.D, &w); err == nil {
			s.Witnessed[w.Witness.CapsuleHash] = w
		}
	case "er":
		var e proto.ER
		if err = json.Unmarshal(r.D, &e); err == nil {
			s.ERs[e.Hash()] = e
		}
	case "ack":
		var a proto.SignedAck
		if err = json.Unmarshal(r.D, &a); err == nil {
			s.Acks[a.Ack.RevocationHash] = a
		}
	case "revvote":
		var v proto.SignedPeerRevocationVote
		if err = json.Unmarshal(r.D, &v); err == nil {
			k := v.Vote.EpochID + "|" + v.Vote.AuthorizationHash
			if s.RevVotes[k] == nil {
				s.RevVotes[k] = map[string]proto.SignedPeerRevocationVote{}
			}
			s.RevVotes[k][v.Vote.PeerID] = v
		}
	case "equiv":
		var p proto.EquivocationProof
		if err = json.Unmarshal(r.D, &p); err == nil {
			s.Equivs[p.Hash()] = p
			s.Quarantined[p.PeerID] = p.Hash()
		}
	case "issuer":
		var c proto.Signed[proto.IssuerCompromise]
		if err = json.Unmarshal(r.D, &c); err == nil {
			s.Issuer[proto.Hash(c)] = c
		}
	case "receipt":
		var rc proto.SignedReceipt
		if err = json.Unmarshal(r.D, &rc); err == nil {
			s.Receipts[rc.Receipt.RevocationHash] = rc
		}
	case "checkpoint":
		var c storedCheckpoint
		if err = json.Unmarshal(r.D, &c); err == nil {
			s.Checkpoint = &c
		}
	case "cpsig":
		var a anchor
		if err = json.Unmarshal(r.D, &a); err == nil {
			h := a.Checkpoint.Hash()
			cur := s.Anchors[h]
			cur.Checkpoint = a.Checkpoint
			for _, n := range a.Sigs {
				dup := false
				for _, o := range cur.Sigs {
					if o.Sig.PeerID == n.Sig.PeerID {
						dup = true
					}
				}
				if !dup {
					cur.Sigs = append(cur.Sigs, n)
				}
			}
			s.Anchors[h] = cur
			s.pruneAnchors()
		}
	case "marks":
		var m map[string]int64
		if err = json.Unmarshal(r.D, &m); err == nil {
			for k, v := range m {
				if v > s.Marks[k] {
					s.Marks[k] = v
				}
			}
		}
	default:
		return fmt.Errorf("peer state: unknown record %q", r.K)
	}
	return err
}

// pruneAnchors keeps the 20 most recent checkpoints.
func (s *state) pruneAnchors() {
	if len(s.Anchors) <= 20 {
		return
	}
	type kv struct {
		h   string
		seq int64
	}
	var all []kv
	for h, a := range s.Anchors {
		all = append(all, kv{h, a.Checkpoint.Seq})
	}
	sort.Slice(all, func(i, j int) bool { return all[i].seq > all[j].seq })
	for _, x := range all[20:] {
		delete(s.Anchors, x.h)
	}
}

// trustHashes returns the sorted hashes of every revocation-related item (anti-entropy digest).
func (s *state) trustHashes() []string {
	var hs []string
	for h := range s.ERs {
		hs = append(hs, "er:"+h)
	}
	for h := range s.Equivs {
		hs = append(hs, "eq:"+h)
	}
	for h := range s.Issuer {
		hs = append(hs, "ic:"+h)
	}
	sort.Strings(hs)
	return hs
}
