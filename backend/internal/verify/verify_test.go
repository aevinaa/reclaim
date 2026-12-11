package verify_test

import (
	"testing"
	"time"

	"github.com/phoenixmesh/phoenixmesh/internal/ea"
	"github.com/phoenixmesh/phoenixmesh/internal/proto"
	"github.com/phoenixmesh/phoenixmesh/internal/sig"
	"github.com/phoenixmesh/phoenixmesh/internal/testenv"
	"github.com/phoenixmesh/phoenixmesh/internal/verify"
)

func TestTwoPersonRule(t *testing.T) {
	e := testenv.New(t)
	now := e.Now
	p, _ := e.Proposal(t, now, "EPOCH-1")
	if err := verify.Authorization(e.Bundle, p, now, true); err != nil {
		t.Fatalf("valid proposal refused: %v", err)
	}
	// Self-approval: alice cannot approve (she also lacks recovery:approve).
	d := e.Declare(t, now)
	self := e.Approve(t, d, "alice", now, "EPOCH-2")
	if err := verify.Approval(e.Bundle, d, self, now, true); err == nil {
		t.Fatal("self-approval accepted (R1)")
	}
	// Auditor and analyst cannot approve; roles come from the directory, not the payload.
	e.OpKeys["dave"] = e.OpKeys["bob"]
	if err := verify.Approval(e.Bundle, d, e.Approve(t, d, "carol", now, "E3"), now, true); err == nil {
		t.Fatal("analyst approval accepted")
	}
	// A signature by bob claiming to be another operator is refused.
	a := e.Approve(t, d, "bob", now, "E4")
	a.Sig.OperatorID = "carol"
	if err := verify.Approval(e.Bundle, d, a, now, true); err == nil {
		t.Fatal("operator id mismatch accepted")
	}
	// Approval reused for another declaration fails.
	d2 := e.Declare(t, now.Add(time.Second))
	if err := verify.Approval(e.Bundle, d2, e.Approve(t, d, "bob", now, "E5"), now, true); err == nil {
		t.Fatal("approval for another declaration accepted")
	}
	// Signature made for one action cannot be used for another (domain separation).
	ap := e.Approve(t, d, "bob", now, "E6")
	rej := proto.Rejection{IncidentID: d.Payload.IncidentID, DeclarationHash: proto.Hash(d.Payload), Approver: "bob", Reason: "x", CreatedAt: proto.FormatTime(now), ExpiresAt: proto.FormatTime(now.Add(time.Minute))}
	if err := verify.Rejection(e.Bundle, d, proto.Signed[proto.Rejection]{Payload: rej, Sig: ap.Sig}, now); err == nil {
		t.Fatal("approval signature reused as rejection")
	}
	// Expired approval cannot start voting.
	if err := verify.Authorization(e.Bundle, p, now.Add(11*time.Minute), true); err == nil {
		t.Fatal("expired authorization accepted")
	}
	// Revoked operator key no longer counts.
	for i := range e.Bundle.Directory.Operators {
		if e.Bundle.Directory.Operators[i].ID == "bob" {
			e.Bundle.Directory.Operators[i].Status = ea.StatusRevoked
		}
	}
	if err := verify.Authorization(e.Bundle, p, now, true); err == nil {
		t.Fatal("approval by a removed operator accepted")
	}
}

func TestQuorumCounting(t *testing.T) {
	e := testenv.New(t)
	p, _ := e.Proposal(t, e.Now, "EPOCH-Q")
	if _, err := verify.Bundle(e.Bundle, e.BundleWith(t, p, "peer-1", "peer-2"), nil, e.Now); err == nil {
		t.Fatal("2 votes authorized")
	}
	if s, err := verify.Bundle(e.Bundle, e.BundleWith(t, p, "peer-1", "peer-2", "peer-3"), nil, e.Now); err != nil || len(s) != 3 {
		t.Fatalf("3 votes: %v", err)
	}
	dup := e.BundleWith(t, p, "peer-1", "peer-1", "peer-2")
	if _, err := verify.Bundle(e.Bundle, dup, nil, e.Now); err == nil {
		t.Fatal("duplicate votes counted")
	}
	if _, err := verify.Bundle(e.Bundle, e.BundleWith(t, p, "peer-1", "peer-2", "peer-3"), map[string]bool{"peer-3": true}, e.Now); err == nil {
		t.Fatal("quarantined peer counted")
	}
	// A vote for another authorization (replayed) is rejected.
	other, _ := e.Proposal(t, e.Now, "EPOCH-OLD")
	b := e.BundleWith(t, p, "peer-1", "peer-2")
	b.Votes = append(b.Votes, e.Vote(t, other.Authorization, "peer-3", e.Now))
	if _, err := verify.Bundle(e.Bundle, b, nil, e.Now); err == nil {
		t.Fatal("replayed vote from another epoch counted")
	}
	// A witness signature is not a vote.
	w := proto.Witness{CapsuleHash: p.Authorization.TrustSnapshotHash, PeerID: "peer-3", WitnessedAt: proto.FormatTime(e.Now)}
	ws, _ := sig.Sign(e.PeerKeys["peer-3"], sig.PeerCapsuleWitness, w)
	b = e.BundleWith(t, p, "peer-1", "peer-2")
	v := verify.VoteFor(p.Authorization, "peer-3", e.Now)
	b.Votes = append(b.Votes, proto.SignedVote{Vote: v, Signature: ws})
	if _, err := verify.Bundle(e.Bundle, b, nil, e.Now); err == nil {
		t.Fatal("witness signature accepted as a vote")
	}
}

func TestRevocationSources(t *testing.T) {
	e := testenv.New(t)
	p, _ := e.Proposal(t, e.Now, "EPOCH-R")
	a := p.Authorization
	if err := verify.ER(e.Bundle, e.OperatorER(t, a, "bob")); err != nil {
		t.Fatalf("operator revocation: %v", err)
	}
	e.OpKeys["dave"] = e.OpKeys["bob"]
	if err := verify.ER(e.Bundle, e.OperatorER(t, a, "dave")); err == nil {
		t.Fatal("auditor revocation accepted")
	}
	vote := func(peer string) proto.SignedPeerRevocationVote {
		v := proto.PeerRevocationVote{EpochID: a.EpochID, AuthorizationHash: a.Hash(), EvidenceType: proto.EvidenceConflicting, EvidenceHash: "ev", PeerID: peer, SignedAt: proto.FormatTime(e.Now)}
		s, _ := sig.Sign(e.PeerKeys[peer], sig.PeerRevocationVote, v)
		return proto.SignedPeerRevocationVote{Vote: v, Signature: s}
	}
	one := proto.ER{EpochID: a.EpochID, AuthorizationHash: a.Hash(), Source: proto.ERSourcePeers, PeerVotes: []proto.SignedPeerRevocationVote{vote("peer-1")}}
	if err := verify.ER(e.Bundle, one); err == nil {
		t.Fatal("a single peer revoked an epoch")
	}
	same := proto.ER{EpochID: a.EpochID, AuthorizationHash: a.Hash(), Source: proto.ERSourcePeers, PeerVotes: []proto.SignedPeerRevocationVote{vote("peer-1"), vote("peer-1")}}
	if err := verify.ER(e.Bundle, same); err == nil {
		t.Fatal("one peer counted twice")
	}
	two := proto.ER{EpochID: a.EpochID, AuthorizationHash: a.Hash(), Source: proto.ERSourcePeers, PeerVotes: []proto.SignedPeerRevocationVote{vote("peer-1"), vote("peer-4")}}
	if err := verify.ER(e.Bundle, two); err != nil {
		t.Fatalf("2-of-5 revocation: %v", err)
	}
	// Equivocation proof.
	p2, _ := e.Proposal(t, e.Now, "EPOCH-R2")
	proof := proto.EquivocationProof{PeerID: "peer-2", AuthA: a, VoteA: e.Vote(t, a, "peer-2", e.Now), AuthB: p2.Authorization, VoteB: e.Vote(t, p2.Authorization, "peer-2", e.Now)}
	if err := verify.ER(e.Bundle, proto.ER{EpochID: a.EpochID, AuthorizationHash: a.Hash(), Source: proto.ERSourceEquivocation, Equivocation: &proof}); err != nil {
		t.Fatalf("equivocation revocation: %v", err)
	}
	proof.VoteB = e.Vote(t, p2.Authorization, "peer-3", e.Now)
	if err := verify.Equivocation(e.Bundle, proof); err == nil {
		t.Fatal("proof with votes by different peers accepted")
	}
}

func TestStatementFreshness(t *testing.T) {
	e := testenv.New(t)
	p, _ := e.Proposal(t, e.Now, "EPOCH-S")
	h := p.Authorization.Hash()
	mk := func(nonce string, ver int64, at time.Time) proto.SignedStatement {
		s := proto.Statement{Nonce: nonce, EpochID: "EPOCH-S", AuthorizationHash: h, State: proto.StateLive, MembershipVersion: ver, PeerTime: proto.FormatTime(at), PeerID: "peer-1"}
		sg, _ := sig.Sign(e.PeerKeys["peer-1"], sig.PeerStatus, s)
		return proto.SignedStatement{Statement: s, Signature: sg}
	}
	if err := verify.Statement(e.Bundle, mk("n1", 1, e.Now), "n1", "EPOCH-S", h, e.Now); err != nil {
		t.Fatal(err)
	}
	if verify.Statement(e.Bundle, mk("old", 1, e.Now), "n1", "EPOCH-S", h, e.Now) == nil {
		t.Fatal("replayed (wrong nonce) statement accepted")
	}
	if verify.Statement(e.Bundle, mk("n1", 0, e.Now), "n1", "EPOCH-S", h, e.Now) == nil {
		t.Fatal("old membership version accepted")
	}
	if verify.Statement(e.Bundle, mk("n1", 1, e.Now.Add(-31*time.Second)), "n1", "EPOCH-S", h, e.Now) == nil {
		t.Fatal("skewed clock accepted")
	}
}
