// Package peer implements one of the five independent recovery peers
// (ARCHITECTURE_V2 §2, §7.2, §8, §9.3, §11). Every decision is made from the
// peer's own durable state and its own verified copy of the EA documents.
package peer

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/phoenixmesh/phoenixmesh/internal/ea"
	"github.com/phoenixmesh/phoenixmesh/internal/gossip"
	"github.com/phoenixmesh/phoenixmesh/internal/proto"
	"github.com/phoenixmesh/phoenixmesh/internal/sig"
	"github.com/phoenixmesh/phoenixmesh/internal/verify"
	"github.com/phoenixmesh/phoenixmesh/internal/wal"
)

// Options wires a peer to its environment (production: services/peer/run.go; tests: in-memory).
type Options struct {
	ID        string
	Key       ed25519.PrivateKey
	Bundle    func() *ea.Bundle
	Allow     func(pkg string, input any) bool // OPA policy evaluation
	StateDir  string
	Transport gossip.Transport
	Lab       bool
	Now       func() time.Time
	Settle    time.Duration
	// Outbound calls (mTLS in production).
	PushLedger    func(ctx context.Context, p proto.TrustPush) (proto.SignedReceipt, error)
	Heartbeat     func(ctx context.Context, hb Heartbeat) error
	FetchSegment  func(ctx context.Context, from, to int64) ([]json.RawMessage, error)
	VerifySegment func(prevHead string, prevSeq int64, seg []json.RawMessage) (string, int64, error)
}

type Peer struct {
	o      Options
	log    *wal.Log
	mu     sync.Mutex
	st     *state
	replay *gossip.Replay
	links  map[string]time.Time
	seq    int64

	labOffline    bool
	labEquivocate bool
	newerManifest int64

	lastFetch  time.Time
	lastServed map[string]time.Time
	metrics    map[string]int64
}

// New opens the peer's durable state and replays it.
func New(o Options) (*Peer, error) {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Settle == 0 {
		o.Settle = time.Second
	}
	l, rec, err := wal.Open(o.StateDir)
	if err != nil {
		return nil, err
	}
	st := newState()
	if rec.Snapshot != nil {
		if err := json.Unmarshal(rec.Snapshot, st); err != nil {
			l.Close()
			return nil, fmt.Errorf("%w: peer snapshot: %v", wal.ErrCorrupted, err)
		}
		fill(st)
	}
	for _, r := range rec.Records {
		var x record
		if err := json.Unmarshal(r, &x); err != nil {
			l.Close()
			return nil, fmt.Errorf("%w: %v", wal.ErrCorrupted, err)
		}
		if err := st.apply(x); err != nil {
			l.Close()
			return nil, err
		}
	}
	if rec.TailTruncated {
		slog.Warn("STATE_TAIL_TRUNCATED", "dir", o.StateDir)
	}
	p := &Peer{o: o, log: l, st: st, replay: gossip.NewReplay(st.Marks), links: map[string]time.Time{},
		lastServed: map[string]time.Time{}, metrics: map[string]int64{}}
	return p, nil
}

// fill initialises nil maps of a snapshot written by an older version.
func fill(s *state) {
	n := newState()
	if s.Votes == nil {
		s.Votes = n.Votes
	}
	if s.Seen == nil {
		s.Seen = n.Seen
	}
	if s.Auths == nil {
		s.Auths = n.Auths
	}
	if s.Proposals == nil {
		s.Proposals = n.Proposals
	}
	if s.OtherVotes == nil {
		s.OtherVotes = n.OtherVotes
	}
	if s.Witnessed == nil {
		s.Witnessed = n.Witnessed
	}
	if s.ERs == nil {
		s.ERs = n.ERs
	}
	if s.Acks == nil {
		s.Acks = n.Acks
	}
	if s.RevVotes == nil {
		s.RevVotes = n.RevVotes
	}
	if s.Equivs == nil {
		s.Equivs = n.Equivs
	}
	if s.Quarantined == nil {
		s.Quarantined = n.Quarantined
	}
	if s.Issuer == nil {
		s.Issuer = n.Issuer
	}
	if s.Receipts == nil {
		s.Receipts = n.Receipts
	}
	if s.Anchors == nil {
		s.Anchors = n.Anchors
	}
	if s.Marks == nil {
		s.Marks = n.Marks
	}
}

func (p *Peer) Close() error { return p.log.Close() }

// commitLocked appends a record durably, then applies it. Effects happen only after.
func (p *Peer) commitLocked(kind string, v any) error {
	d, err := json.Marshal(v)
	if err != nil {
		return err
	}
	r := record{K: kind, D: d}
	if err := p.log.Append(r); err != nil {
		return err
	}
	if err := p.st.apply(r); err != nil {
		return err
	}
	if p.log.Pending() > 2000 {
		p.st.Marks = p.replay.Marks()
		if err := p.log.Snapshot(p.st); err != nil {
			slog.Error("snapshot failed", "err", err)
		}
	}
	return nil
}

func (p *Peer) bundle() *ea.Bundle { return p.o.Bundle() }

func (p *Peer) count(k string) { p.metrics[k]++ }

// ---------------- gossip ----------------

func (p *Peer) publishLocked(msgType string, body any) {
	if p.o.Transport == nil || p.labOffline {
		return
	}
	n := p.o.Now()
	s := n.UnixNano()
	if s <= p.seq {
		s = p.seq + 1
	}
	p.seq = s
	_, data, err := gossip.New(p.o.Key, p.o.ID, msgType, s, p.bundle().Manifest.Version, body, n)
	if err != nil {
		slog.Warn("gossip build failed", "type", msgType, "err", err)
		return
	}
	if err := p.o.Transport.Publish(data); err != nil {
		slog.Debug("gossip publish failed", "type", msgType, "err", err)
	}
}

// Deliver is called by the transport with raw gossip bytes.
func (p *Peer) Deliver(data []byte) {
	if len(data) > gossip.MaxMessage {
		return
	}
	var e gossip.Envelope
	if json.Unmarshal(data, &e) != nil || e.Sender == p.o.ID {
		return
	}
	b := p.bundle()
	now := p.o.Now()
	if err := gossip.Verify(b, e, now); err != nil {
		p.mu.Lock()
		p.count("gossip_rejected")
		p.mu.Unlock()
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.labOffline || !p.replay.Accept(e, now) {
		return
	}
	p.links[e.Sender] = now
	if e.MembershipVersion > b.Manifest.Version && e.MembershipVersion > p.newerManifest {
		p.newerManifest = e.MembershipVersion
	}
	if e.Type != gossip.Heartbeat && e.Type != gossip.RevocationDigest && e.Type != gossip.ManifestSeen {
		_ = p.commitLocked("marks", map[string]int64{e.Sender: e.Seq})
	}
	p.count("gossip_" + strings.ToLower(e.Type))
	if err := p.handleLocked(b, e, now); err != nil {
		slog.Debug("gossip ignored", "type", e.Type, "sender", e.Sender, "err", err)
	}
}

type voteCast struct {
	Authorization proto.Authorization `json:"authorization"`
	Vote          proto.SignedVote    `json:"vote"`
}

type conflict struct {
	A proto.Proposal `json:"a"`
	B proto.Proposal `json:"b"`
}

type items struct {
	ERs     []proto.ER                             `json:"ers,omitempty"`
	Equivs  []proto.EquivocationProof              `json:"equivocations,omitempty"`
	Issuers []proto.Signed[proto.IssuerCompromise] `json:"issuer_compromises,omitempty"`
}

type fetch struct {
	Have []string `json:"have"`
}

type cpsig struct {
	Checkpoint proto.Checkpoint          `json:"checkpoint"`
	Sig        proto.SignedCheckpointSig `json:"sig"`
}

func (p *Peer) handleLocked(b *ea.Bundle, e gossip.Envelope, now time.Time) error {
	switch e.Type {
	case gossip.Heartbeat, gossip.RevocationAck:
		return nil
	case gossip.ManifestSeen:
		var m struct {
			Version int64 `json:"version"`
		}
		if err := json.Unmarshal(e.Body, &m); err != nil {
			return err
		}
		if m.Version > b.Manifest.Version && m.Version > p.newerManifest {
			p.newerManifest = m.Version
		}
		return nil
	case gossip.ProposalSeen:
		var pr proto.Proposal
		if err := json.Unmarshal(e.Body, &pr); err != nil {
			return err
		}
		// Only fully verified proposals (both operator signatures) count as evidence.
		if err := verify.Authorization(b, pr, now, false); err != nil {
			return err
		}
		return p.notePropoalLocked(b, pr, now)
	case gossip.VoteCast:
		var vc voteCast
		if err := json.Unmarshal(e.Body, &vc); err != nil {
			return err
		}
		if vc.Vote.Vote.PeerID != e.Sender {
			return errors.New("vote relayed by another peer")
		}
		if err := verify.Vote(b, vc.Authorization, vc.Vote); err != nil {
			return err
		}
		return p.noteVoteLocked(b, vc.Authorization, vc.Vote, now)
	case gossip.Conflict:
		var c conflict
		if err := json.Unmarshal(e.Body, &c); err != nil {
			return err
		}
		return p.conflictLocked(b, c.A, c.B, now)
	case gossip.EquivocationProof:
		var ep proto.EquivocationProof
		if err := json.Unmarshal(e.Body, &ep); err != nil {
			return err
		}
		return p.acceptEquivocationLocked(b, ep, now)
	case gossip.EpochRevocation:
		var er proto.ER
		if err := json.Unmarshal(e.Body, &er); err != nil {
			return err
		}
		return p.acceptERLocked(b, er, now)
	case gossip.PeerRevocationVote:
		var v proto.SignedPeerRevocationVote
		if err := json.Unmarshal(e.Body, &v); err != nil {
			return err
		}
		return p.acceptRevocationVoteLocked(b, v, now)
	case gossip.IssuerCompromise:
		var c proto.Signed[proto.IssuerCompromise]
		if err := json.Unmarshal(e.Body, &c); err != nil {
			return err
		}
		return p.acceptIssuerLocked(b, c, now)
	case gossip.RevocationDigest:
		var d proto.Digest
		if err := json.Unmarshal(e.Body, &d); err != nil {
			return err
		}
		if d != p.digestLocked() && now.Sub(p.lastFetch) > 5*time.Second {
			p.lastFetch = now
			p.publishLocked(gossip.RevocationFetch, fetch{Have: p.st.trustHashes()})
		}
		return nil
	case gossip.RevocationFetch:
		var f fetch
		if err := json.Unmarshal(e.Body, &f); err != nil {
			return err
		}
		if now.Sub(p.lastServed[e.Sender]) < 5*time.Second {
			return nil
		}
		p.lastServed[e.Sender] = now
		p.serveMissingLocked(f.Have)
		return nil
	case gossip.RevocationItems:
		var it items
		if err := json.Unmarshal(e.Body, &it); err != nil {
			return err
		}
		for _, er := range it.ERs {
			_ = p.acceptERLocked(b, er, now)
		}
		for _, eq := range it.Equivs {
			_ = p.acceptEquivocationLocked(b, eq, now)
		}
		for _, ic := range it.Issuers {
			_ = p.acceptIssuerLocked(b, ic, now)
		}
		return nil
	case gossip.CheckpointSig:
		var c cpsig
		if err := json.Unmarshal(e.Body, &c); err != nil {
			return err
		}
		s := c.Sig.Sig
		if s.PeerID != e.Sender || s.CheckpointHash != c.Checkpoint.Hash() || s.Seq != c.Checkpoint.Seq || s.HeadHash != c.Checkpoint.HeadHash {
			return errors.New("checkpoint signature does not match")
		}
		pub, _, err := b.Manifest.ActiveKey(s.PeerID)
		if err != nil {
			return err
		}
		if err := sig.Verify(pub, sig.PeerCheckpoint, s, c.Sig.Signature); err != nil {
			return err
		}
		return p.commitLocked("cpsig", anchor{Checkpoint: c.Checkpoint, Sigs: []proto.SignedCheckpointSig{c.Sig}})
	}
	return fmt.Errorf("unknown gossip type %s", e.Type)
}

func (p *Peer) digestLocked() proto.Digest {
	hs := p.st.trustHashes()
	h := sha256.Sum256([]byte(strings.Join(hs, "\n")))
	return proto.Digest{Count: len(hs), SHA256: fmt.Sprintf("%x", h[:])}
}

func (p *Peer) serveMissingLocked(have []string) {
	hv := map[string]bool{}
	for _, h := range have {
		hv[h] = true
	}
	var batch items
	size := 0
	flush := func() {
		if len(batch.ERs)+len(batch.Equivs)+len(batch.Issuers) > 0 {
			p.publishLocked(gossip.RevocationItems, batch)
		}
		batch, size = items{}, 0
	}
	add := func(n int) {
		size += n
		if size > 20<<10 {
			flush()
		}
	}
	for h, er := range p.st.ERs {
		if !hv["er:"+h] {
			batch.ERs = append(batch.ERs, er)
			b, _ := json.Marshal(er)
			add(len(b))
		}
	}
	for h, eq := range p.st.Equivs {
		if !hv["eq:"+h] {
			batch.Equivs = append(batch.Equivs, eq)
			b, _ := json.Marshal(eq)
			add(len(b))
		}
	}
	for h, ic := range p.st.Issuer {
		if !hv["ic:"+h] {
			batch.Issuers = append(batch.Issuers, ic)
			b, _ := json.Marshal(ic)
			add(len(b))
		}
	}
	flush()
}

// notePropoalLocked records a verified proposal; a second, different authorization
// for the same epoch is conflict evidence (rule 2).
func (p *Peer) notePropoalLocked(b *ea.Bundle, pr proto.Proposal, now time.Time) error {
	h := pr.Authorization.Hash()
	if prev, ok := p.st.Seen[pr.Authorization.EpochID]; ok && prev != h {
		if other, ok := p.st.Proposals[prev]; ok {
			p.publishLocked(gossip.Conflict, conflict{A: other, B: pr})
			return p.conflictLocked(b, other, pr, now)
		}
	}
	if _, ok := p.st.Proposals[h]; ok {
		return nil
	}
	return p.commitLocked("seen", pr)
}

// conflictLocked: two verified, different authorizations that are both live for the
// same epoch (or overlap) are evidence; this peer casts a revocation vote on each.
func (p *Peer) conflictLocked(b *ea.Bundle, a, c proto.Proposal, now time.Time) error {
	if err := verify.Authorization(b, a, now, false); err != nil {
		return err
	}
	if err := verify.Authorization(b, c, now, false); err != nil {
		return err
	}
	ha, hc := a.Authorization.Hash(), c.Authorization.Hash()
	if ha == hc || (a.Authorization.EpochID != c.Authorization.EpochID && !proto.Overlaps(a.Authorization, c.Authorization)) {
		return errors.New("not a conflict")
	}
	evidence := proto.Hash([]string{ha, hc})
	if ha > hc {
		evidence = proto.Hash([]string{hc, ha})
	}
	for _, x := range []proto.Authorization{a.Authorization, c.Authorization} {
		if err := p.castRevocationVoteLocked(b, x, proto.EvidenceConflicting, evidence, now); err != nil {
			slog.Warn("revocation vote failed", "err", err)
		}
	}
	return nil
}

func (p *Peer) castRevocationVoteLocked(b *ea.Bundle, a proto.Authorization, evType, evHash string, now time.Time) error {
	k := a.EpochID + "|" + a.Hash()
	if _, done := p.st.RevVotes[k][p.o.ID]; done {
		return nil
	}
	v := proto.PeerRevocationVote{EpochID: a.EpochID, AuthorizationHash: a.Hash(), EvidenceType: evType, EvidenceHash: evHash, PeerID: p.o.ID, SignedAt: proto.FormatTime(now)}
	s, err := sig.Sign(p.o.Key, sig.PeerRevocationVote, v)
	if err != nil {
		return err
	}
	sv := proto.SignedPeerRevocationVote{Vote: v, Signature: s}
	if err := p.commitLocked("revvote", sv); err != nil {
		return err
	}
	p.publishLocked(gossip.PeerRevocationVote, sv)
	return p.maybeBuildPeerERLocked(b, k, now)
}

func (p *Peer) acceptRevocationVoteLocked(b *ea.Bundle, sv proto.SignedPeerRevocationVote, now time.Time) error {
	v := sv.Vote
	pub, _, err := b.Manifest.ActiveKey(v.PeerID)
	if err != nil {
		return err
	}
	if err := sig.Verify(pub, sig.PeerRevocationVote, v, sv.Signature); err != nil {
		return err
	}
	k := v.EpochID + "|" + v.AuthorizationHash
	if _, ok := p.st.RevVotes[k][v.PeerID]; ok {
		return nil
	}
	if err := p.commitLocked("revvote", sv); err != nil {
		return err
	}
	return p.maybeBuildPeerERLocked(b, k, now)
}

// maybeBuildPeerERLocked builds a 2-of-5 peer ER once two distinct peers have voted.
func (p *Peer) maybeBuildPeerERLocked(b *ea.Bundle, k string, now time.Time) error {
	votes := p.st.RevVotes[k]
	if len(votes) < 2 {
		return nil
	}
	ids := make([]string, 0, len(votes))
	for id := range votes {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	var sv []proto.SignedPeerRevocationVote
	for _, id := range ids[:2] {
		sv = append(sv, votes[id])
	}
	epoch, hash, _ := strings.Cut(k, "|")
	er := proto.ER{EpochID: epoch, AuthorizationHash: hash, Source: proto.ERSourcePeers, Reason: "evidence-backed votes from two peers", PeerVotes: sv}
	return p.acceptERLocked(b, er, now)
}

// noteVoteLocked records another peer's vote and detects equivocation.
func (p *Peer) noteVoteLocked(b *ea.Bundle, a proto.Authorization, v proto.SignedVote, now time.Time) error {
	h := a.Hash()
	if _, ok := p.st.Auths[h]; !ok {
		if err := p.commitLocked("auth", a); err != nil {
			return err
		}
	}
	if _, ok := p.st.OtherVotes[v.Vote.PeerID][h]; !ok {
		if err := p.commitLocked("othervote", v); err != nil {
			return err
		}
	}
	for h2, v2 := range p.st.OtherVotes[v.Vote.PeerID] {
		if h2 == h {
			continue
		}
		a2, ok := p.st.Auths[h2]
		if !ok || !proto.Overlaps(a, a2) {
			continue
		}
		proof := proto.EquivocationProof{PeerID: v.Vote.PeerID, AuthA: a2, VoteA: v2, AuthB: a, VoteB: v}
		if err := verify.Equivocation(b, proof); err != nil {
			continue
		}
		p.publishLocked(gossip.EquivocationProof, proof)
		return p.acceptEquivocationLocked(b, proof, now)
	}
	return nil
}

// acceptEquivocationLocked quarantines the peer and revokes both authorizations
// (two separately recorded effects, §8.4).
func (p *Peer) acceptEquivocationLocked(b *ea.Bundle, ep proto.EquivocationProof, now time.Time) error {
	if err := verify.Equivocation(b, ep); err != nil {
		return err
	}
	if _, ok := p.st.Equivs[ep.Hash()]; !ok {
		if err := p.commitLocked("equiv", ep); err != nil {
			return err
		}
		slog.Warn("EQUIVOCATION_PROOF accepted: peer quarantined", "peer", ep.PeerID)
	}
	for _, a := range []proto.Authorization{ep.AuthA, ep.AuthB} {
		er := proto.ER{EpochID: a.EpochID, AuthorizationHash: a.Hash(), Source: proto.ERSourceEquivocation, Reason: "peer " + ep.PeerID + " equivocated", Equivocation: &ep}
		if err := p.acceptERLocked(b, er, now); err != nil {
			return err
		}
	}
	return nil
}

// acceptERLocked verifies, fsyncs, acknowledges and propagates an epoch revocation.
func (p *Peer) acceptERLocked(b *ea.Bundle, er proto.ER, now time.Time) error {
	h := er.Hash()
	if _, ok := p.st.ERs[h]; ok {
		return nil
	}
	if err := verify.ER(b, er); err != nil {
		return err
	}
	if err := p.commitLocked("er", er); err != nil {
		return err
	}
	ack := proto.RevocationAck{RevocationHash: h, EpochID: er.EpochID, StoredAt: proto.FormatTime(now), PeerID: p.o.ID}
	s, err := sig.Sign(p.o.Key, sig.PeerRevocationAck, ack)
	if err != nil {
		return err
	}
	sa := proto.SignedAck{Ack: ack, Signature: s}
	if err := p.commitLocked("ack", sa); err != nil {
		return err
	}
	slog.Info("EPOCH_REVOCATION stored", "epoch", er.EpochID, "source", er.Source, "hash", h)
	p.publishLocked(gossip.EpochRevocation, er)
	p.publishLocked(gossip.RevocationAck, sa)
	go p.pushOnce(proto.TrustPush{ER: &er})
	return nil
}

func (p *Peer) acceptIssuerLocked(b *ea.Bundle, c proto.Signed[proto.IssuerCompromise], now time.Time) error {
	h := proto.Hash(c)
	if _, ok := p.st.Issuer[h]; ok {
		return nil
	}
	if err := verify.IssuerCompromise(b, c, now); err != nil {
		return err
	}
	if err := p.commitLocked("issuer", c); err != nil {
		return err
	}
	slog.Info("ISSUER_COMPROMISE stored", "kid", c.Payload.Kid)
	p.publishLocked(gossip.IssuerCompromise, c)
	go p.pushOnce(proto.TrustPush{IssuerCompromise: &c})
	return nil
}

// ---------------- ledger push (until receipt) ----------------

func (p *Peer) pushOnce(tp proto.TrustPush) {
	if p.o.PushLedger == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	rc, err := p.o.PushLedger(ctx, tp)
	if err != nil {
		return // retried by the push loop
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.verifyReceipt(rc, tp.Hash()); err != nil {
		slog.Warn("ledger receipt rejected", "err", err)
		return
	}
	if _, ok := p.st.Receipts[rc.Receipt.RevocationHash]; !ok {
		_ = p.commitLocked("receipt", rc)
	}
}

func (p *Peer) verifyReceipt(rc proto.SignedReceipt, hash string) error {
	if rc.Receipt.RevocationHash != hash {
		return errors.New("receipt is for another item")
	}
	pub, err := sig.DecodePublic(p.bundle().Trust.LedgerReceiptKey)
	if err != nil {
		return err
	}
	return sig.Verify(pub, sig.LedgerReceipt, rc.Receipt, rc.Signature)
}

// pending returns trust items without a ledger receipt.
func (p *Peer) pending() []proto.TrustPush {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []proto.TrustPush
	for h, er := range p.st.ERs {
		if _, ok := p.st.Receipts[h]; !ok {
			e := er
			out = append(out, proto.TrustPush{ER: &e})
		}
	}
	for h, c := range p.st.Issuer {
		if _, ok := p.st.Receipts[h]; !ok {
			x := c
			out = append(out, proto.TrustPush{IssuerCompromise: &x})
		}
	}
	return out
}

// ---------------- voting (§7.2, §8.2) ----------------

var ErRefused = errors.New("refused")

func (p *Peer) quarantinedLocked() map[string]bool {
	q := map[string]bool{}
	for id := range p.st.Quarantined {
		q[id] = true
	}
	return q
}

func (p *Peer) revokedLocked(h string) bool {
	for _, er := range p.st.ERs {
		if er.AuthorizationHash == h {
			return true
		}
	}
	return false
}

// conflictingLiveLocked implements rule 1: no other overlapping, unexpired,
// unrevoked authorization that this peer signed or saw 3 votes for.
func (p *Peer) conflictingLiveLocked(a proto.Authorization, now time.Time) (string, bool) {
	h := a.Hash()
	live := func(x proto.Authorization) bool {
		_, e, err := x.Window()
		return err == nil && now.Before(e) && !p.revokedLocked(x.Hash())
	}
	for oh, v := range p.st.Votes {
		if oh != h && live(v.Auth) && proto.Overlaps(a, v.Auth) {
			return oh, true
		}
	}
	counts := map[string]int{}
	for _, m := range p.st.OtherVotes {
		for oh := range m {
			counts[oh]++
		}
	}
	for oh, n := range counts {
		if oh == h || n < ea.Threshold {
			continue
		}
		if x, ok := p.st.Auths[oh]; ok && live(x) && proto.Overlaps(a, x) {
			return oh, true
		}
	}
	return "", false
}

func (p *Peer) checkProposalLocked(b *ea.Bundle, pr proto.Proposal, now time.Time) error {
	a := pr.Authorization
	h := a.Hash()
	if err := verify.Eligible(b, p.o.ID, p.quarantinedLocked()); err != nil {
		return fmt.Errorf("this peer may not vote: %w", err)
	}
	if p.newerManifest > b.Manifest.Version {
		return fmt.Errorf("a newer manifest (v%d) has been seen but not loaded", p.newerManifest)
	}
	if a.MembershipVersion != b.Manifest.Version {
		return fmt.Errorf("authorization is for manifest v%d, this peer holds v%d", a.MembershipVersion, b.Manifest.Version)
	}
	if !(ByzantineCompiledIn && p.labEquivocate) { // a lab-Byzantine peer (lab build only) ignores revocations and rules 1–2
		if p.revokedLocked(h) {
			return errors.New("authorization has been revoked")
		}
		if prev, ok := p.st.Seen[a.EpochID]; ok && prev != h {
			if other, ok := p.st.Proposals[prev]; ok {
				p.publishLocked(gossip.Conflict, conflict{A: other, B: pr})
				_ = p.conflictLocked(b, other, pr, now)
			}
			return errors.New("rule 2: a different authorization was already seen for this epoch")
		}
		if oh, bad := p.conflictingLiveLocked(a, now); bad {
			return fmt.Errorf("rule 1: conflicting live authorization %s", oh[:12])
		}
	}
	return nil
}

func (p *Peer) policyInputLocked(b *ea.Bundle, pr proto.Proposal, now time.Time) map[string]any {
	a := pr.Authorization
	c, _ := b.Capsule(a.TrustSnapshotHash)
	cs, ce, _ := a.Window()
	_, witnessed := p.st.Witnessed[a.TrustSnapshotHash]
	_, conflictLive := p.conflictingLiveLocked(a, now)
	ini, _ := b.Directory.Find(pr.Declaration.Payload.Initiator)
	apr, _ := b.Directory.Find(pr.Approval.Payload.Approver)
	return map[string]any{
		"declaration":                    map[string]any{"requests_recovery": pr.Declaration.Payload.RequestsRecovery, "initiator": pr.Declaration.Payload.Initiator},
		"approval":                       map[string]any{"approver": pr.Approval.Payload.Approver},
		"initiator_permissions":          ea.Permissions(ini.Roles),
		"approver_permissions":           ea.Permissions(apr.Roles),
		"lifetime_seconds":               int64(ce.Sub(cs) / time.Second),
		"limits":                         map[string]any{"max_epoch_lifetime_seconds": b.Trust.MaxEpochLifetimeSec, "max_credential_ttl_seconds": b.Trust.MaxCredentialTTLSec},
		"authorization":                  map[string]any{"max_credential_ttl_seconds": a.MaxCredentialTTLSec, "permissions": a.Permissions, "workloads": a.Workloads},
		"capsule":                        map[string]any{"allowed_actions": c.AllowedActions, "workload": c.Workload},
		"capsule_witnessed":              witnessed,
		"conflicting_live_authorization": conflictLive && !(ByzantineCompiledIn && p.labEquivocate),
		"now_unix":                       now.Unix(),
		"expires_unix":                   ce.Unix(),
	}
}

// Propose handles POST /v2/proposal: verify, settle, re-check, persist, sign, gossip.
func (p *Peer) Propose(ctx context.Context, pr proto.Proposal) (proto.SignedVote, error) {
	b := p.bundle()
	now := p.o.Now()
	if err := verify.Authorization(b, pr, now, true); err != nil {
		return proto.SignedVote{}, fmt.Errorf("%w: %v", ErRefused, err)
	}
	h := pr.Authorization.Hash()
	p.mu.Lock()
	if p.labOffline {
		p.mu.Unlock()
		return proto.SignedVote{}, errors.New("peer unavailable")
	}
	if v, ok := p.st.Votes[h]; ok {
		p.mu.Unlock()
		return v.Vote, nil // idempotent re-send after restart (Ed25519 is deterministic)
	}
	if _, ok := p.st.Witnessed[pr.Authorization.TrustSnapshotHash]; !ok {
		p.mu.Unlock()
		return proto.SignedVote{}, fmt.Errorf("%w: capsule not witnessed by this peer", ErRefused)
	}
	if err := p.checkProposalLocked(b, pr, now); err != nil {
		p.mu.Unlock()
		return proto.SignedVote{}, fmt.Errorf("%w: %v", ErRefused, err)
	}
	if err := p.notePropoalLocked(b, pr, now); err != nil {
		p.mu.Unlock()
		return proto.SignedVote{}, err
	}
	p.publishLocked(gossip.ProposalSeen, pr)
	p.mu.Unlock()

	select { // settling time: let parallel proposals become visible (rule 3)
	case <-ctx.Done():
		return proto.SignedVote{}, ctx.Err()
	case <-time.After(p.o.Settle):
	}

	b = p.bundle()
	now = p.o.Now()
	p.mu.Lock()
	defer p.mu.Unlock()
	if v, ok := p.st.Votes[h]; ok {
		return v.Vote, nil
	}
	if err := p.checkProposalLocked(b, pr, now); err != nil {
		return proto.SignedVote{}, fmt.Errorf("%w: %v", ErRefused, err)
	}
	if err := verify.Authorization(b, pr, now, true); err != nil {
		return proto.SignedVote{}, fmt.Errorf("%w: %v", ErRefused, err)
	}
	if p.o.Allow == nil || !p.o.Allow("recovery", p.policyInputLocked(b, pr, now)) {
		return proto.SignedVote{}, fmt.Errorf("%w: recovery.rego denied", ErRefused)
	}
	v := verify.VoteFor(pr.Authorization, p.o.ID, now)
	s, err := sig.Sign(p.o.Key, sig.PeerEpochVote, v)
	if err != nil {
		return proto.SignedVote{}, err
	}
	sv := proto.SignedVote{Vote: v, Signature: s}
	// Durable before the signature leaves this process.
	if err := p.commitLocked("vote", voteRec{Auth: pr.Authorization, Vote: sv}); err != nil {
		return proto.SignedVote{}, err
	}
	p.count("votes_signed")
	slog.Info("vote signed", "epoch", pr.Authorization.EpochID, "authorization", h[:12])
	p.publishLocked(gossip.VoteCast, voteCast{Authorization: pr.Authorization, Vote: sv})
	return sv, nil
}

// ---------------- capsule witness, challenge ----------------

func (p *Peer) Witness(capsuleHash string) (proto.SignedWitness, error) {
	b := p.bundle()
	now := p.o.Now()
	c, ok := b.Capsule(capsuleHash)
	if !ok {
		return proto.SignedWitness{}, errors.New("capsule has no EA provenance")
	}
	if err := c.Valid(now); err != nil {
		return proto.SignedWitness{}, err
	}
	if c.ComputeHash() != capsuleHash {
		return proto.SignedWitness{}, errors.New("capsule hash computed by this peer differs")
	}
	self, _ := b.Manifest.Peer(p.o.ID)
	if !self.Has(ea.CapWitness) {
		return proto.SignedWitness{}, errors.New("this peer lacks WITNESS")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.labOffline {
		return proto.SignedWitness{}, errors.New("peer unavailable")
	}
	if w, ok := p.st.Witnessed[capsuleHash]; ok {
		return w, nil
	}
	w := proto.Witness{CapsuleHash: capsuleHash, PeerID: p.o.ID, WitnessedAt: proto.FormatTime(now)}
	s, err := sig.Sign(p.o.Key, sig.PeerCapsuleWitness, w)
	if err != nil {
		return proto.SignedWitness{}, err
	}
	sw := proto.SignedWitness{Witness: w, Signature: s}
	if err := p.commitLocked("witness", sw); err != nil {
		return proto.SignedWitness{}, err
	}
	return sw, nil
}

func (p *Peer) Challenge(nonce string) (proto.SignedChallengeResponse, error) {
	if len(nonce) < 16 {
		return proto.SignedChallengeResponse{}, errors.New("nonce too short")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.labOffline {
		return proto.SignedChallengeResponse{}, errors.New("peer unavailable")
	}
	r := proto.ChallengeResponse{Nonce: nonce, PeerID: p.o.ID, At: proto.FormatTime(p.o.Now()), MembershipVersion: p.bundle().Manifest.Version, VerifiedLinks: p.linksLocked()}
	s, err := sig.Sign(p.o.Key, sig.PeerChallenge, r)
	return proto.SignedChallengeResponse{Response: r, Signature: s}, err
}

func (p *Peer) linksLocked() []string {
	now := p.o.Now()
	var out []string
	for id, t := range p.links {
		if now.Sub(t) <= 8*time.Second {
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out
}

// ---------------- revocation intake and status ----------------

// PushRevocation handles a direct ER push (coordinator) and returns this peer's ack.
func (p *Peer) PushRevocation(tp proto.TrustPush) (any, error) {
	b := p.bundle()
	now := p.o.Now()
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.labOffline {
		return nil, errors.New("peer unavailable")
	}
	switch {
	case tp.ER != nil:
		if err := p.acceptERLocked(b, *tp.ER, now); err != nil {
			return nil, err
		}
		return p.st.Acks[tp.ER.Hash()], nil
	case tp.Equivocation != nil:
		if err := p.acceptEquivocationLocked(b, *tp.Equivocation, now); err != nil {
			return nil, err
		}
		return map[string]string{"status": "stored"}, nil
	case tp.IssuerCompromise != nil:
		if err := p.acceptIssuerLocked(b, *tp.IssuerCompromise, now); err != nil {
			return nil, err
		}
		return map[string]string{"status": "stored"}, nil
	}
	return nil, errors.New("empty push")
}

// Status answers a ledger status query with a nonce-bound signed statement (§9.3.3).
func (p *Peer) Status(req proto.StatusRequest) (proto.SignedStatement, error) {
	if len(req.Nonce) < 32 {
		return proto.SignedStatement{}, errors.New("nonce must be 128 bits")
	}
	b := p.bundle()
	now := p.o.Now()
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.labOffline {
		return proto.SignedStatement{}, errors.New("peer unavailable")
	}
	s := proto.Statement{Nonce: req.Nonce, EpochID: req.EpochID, AuthorizationHash: req.AuthorizationHash, State: proto.StateUnknown,
		Revocations: []proto.ER{}, Equivocations: []proto.EquivocationProof{}, MembershipVersion: b.Manifest.Version,
		PeerTime: proto.FormatTime(now), PeerID: p.o.ID}
	d := p.digestLocked()
	s.RevocationDigest = d.SHA256
	for _, er := range p.st.ERs {
		if er.AuthorizationHash == req.AuthorizationHash || er.EpochID == req.EpochID {
			s.Revocations = append(s.Revocations, er)
		}
	}
	for _, eq := range p.st.Equivs {
		if eq.AuthA.Hash() == req.AuthorizationHash || eq.AuthB.Hash() == req.AuthorizationHash {
			s.Equivocations = append(s.Equivocations, eq)
		}
	}
	_, known := p.st.Auths[req.AuthorizationHash]
	switch {
	case len(s.Revocations) > 0 || len(s.Equivocations) > 0:
		s.State = proto.StateRevoked
	case known:
		s.State = proto.StateLive
	}
	signature, err := sig.Sign(p.o.Key, sig.PeerStatus, s)
	return proto.SignedStatement{Statement: s, Signature: signature}, err
}

// DigestAndHashes serves the ledger's anti-entropy pull.
func (p *Peer) DigestAndHashes() (proto.Digest, []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.digestLocked(), p.st.trustHashes()
}

// Items returns the requested trust items.
func (p *Peer) Items(hashes []string) items {
	p.mu.Lock()
	defer p.mu.Unlock()
	var it items
	for _, h := range hashes {
		kind, x, _ := strings.Cut(h, ":")
		switch kind {
		case "er":
			if v, ok := p.st.ERs[x]; ok {
				it.ERs = append(it.ERs, v)
			}
		case "eq":
			if v, ok := p.st.Equivs[x]; ok {
				it.Equivs = append(it.Equivs, v)
			}
		case "ic":
			if v, ok := p.st.Issuer[x]; ok {
				it.Issuers = append(it.Issuers, v)
			}
		}
	}
	return it
}

// ---------------- checkpoints (§11) ----------------

// Countersign verifies that cp extends this peer's stored checkpoint by fetching
// and recomputing the event segment, then countersigns and stores it durably.
func (p *Peer) Countersign(ctx context.Context, cp proto.Checkpoint) (proto.SignedCheckpointSig, error) {
	p.mu.Lock()
	prevHead, prevSeq := "", int64(0)
	if p.st.Checkpoint != nil {
		prevHead, prevSeq = p.st.Checkpoint.Checkpoint.HeadHash, p.st.Checkpoint.Checkpoint.Seq
	}
	off := p.labOffline
	p.mu.Unlock()
	if off {
		return proto.SignedCheckpointSig{}, errors.New("peer unavailable")
	}
	if cp.Seq < prevSeq {
		return proto.SignedCheckpointSig{}, fmt.Errorf("checkpoint seq %d is below stored %d (truncation refused)", cp.Seq, prevSeq)
	}
	if cp.Seq > prevSeq {
		seg, err := p.o.FetchSegment(ctx, prevSeq+1, cp.Seq)
		if err != nil {
			return proto.SignedCheckpointSig{}, err
		}
		head, seq, err := p.o.VerifySegment(prevHead, prevSeq, seg)
		if err != nil {
			return proto.SignedCheckpointSig{}, err
		}
		if seq != cp.Seq || head != cp.HeadHash {
			return proto.SignedCheckpointSig{}, errors.New("checkpoint head does not match the recomputed chain")
		}
	} else if cp.HeadHash != prevHead {
		return proto.SignedCheckpointSig{}, errors.New("checkpoint rewrites stored head")
	}
	cs := proto.CheckpointSig{CheckpointHash: cp.Hash(), Seq: cp.Seq, HeadHash: cp.HeadHash, PeerID: p.o.ID}
	s, err := sig.Sign(p.o.Key, sig.PeerCheckpoint, cs)
	if err != nil {
		return proto.SignedCheckpointSig{}, err
	}
	scs := proto.SignedCheckpointSig{Sig: cs, Signature: s}
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.commitLocked("checkpoint", storedCheckpoint{Checkpoint: cp, Hash: cp.Hash()}); err != nil {
		return scs, err
	}
	if err := p.commitLocked("cpsig", anchor{Checkpoint: cp, Sigs: []proto.SignedCheckpointSig{scs}}); err != nil {
		return scs, err
	}
	p.publishLocked(gossip.CheckpointSig, cpsig{Checkpoint: cp, Sig: scs})
	return scs, nil
}

// Anchors returns stored checkpoints with every countersignature this peer holds.
func (p *Peer) Anchors() []anchor {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]anchor, 0, len(p.st.Anchors))
	for _, a := range p.st.Anchors {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Checkpoint.Seq > out[j].Checkpoint.Seq })
	return out
}

// ---------------- heartbeat to coordinator ----------------

// Heartbeat is pushed to the coordinator every 2 s (§16.2 /v2/peer/heartbeat).
type Heartbeat struct {
	PeerID        string                                 `json:"peer_id"`
	Links         []string                               `json:"verified_links"`
	Acks          []proto.SignedAck                      `json:"acks"`
	ERs           []proto.ER                             `json:"ers"`
	Equivocations []proto.EquivocationProof              `json:"equivocations"`
	Issuers       []proto.Signed[proto.IssuerCompromise] `json:"issuer_compromises"`
	Receipts      []proto.SignedReceipt                  `json:"receipts"`
	Votes         []voteCast                             `json:"votes"`
	Witnessed     []proto.SignedWitness                  `json:"witnessed"`
	CheckpointSeq int64                                  `json:"checkpoint_seq"`
	LabOffline    bool                                   `json:"lab_offline"`
	LabByzantine  bool                                   `json:"lab_byzantine"`
	NewerManifest int64                                  `json:"newer_manifest_seen"`
}

func (p *Peer) heartbeat() Heartbeat {
	p.mu.Lock()
	defer p.mu.Unlock()
	hb := Heartbeat{PeerID: p.o.ID, Links: p.linksLocked(), LabOffline: p.labOffline, LabByzantine: p.labEquivocate, NewerManifest: p.newerManifest}
	for _, a := range p.st.Acks {
		hb.Acks = append(hb.Acks, a)
	}
	for _, e := range p.st.ERs {
		hb.ERs = append(hb.ERs, e)
	}
	for _, e := range p.st.Equivs {
		hb.Equivocations = append(hb.Equivocations, e)
	}
	for _, c := range p.st.Issuer {
		hb.Issuers = append(hb.Issuers, c)
	}
	for _, r := range p.st.Receipts {
		hb.Receipts = append(hb.Receipts, r)
	}
	now := p.o.Now()
	for _, v := range p.st.Votes {
		if _, e, err := v.Auth.Window(); err == nil && now.Before(e) {
			hb.Votes = append(hb.Votes, voteCast{Authorization: v.Auth, Vote: v.Vote})
		}
	}
	for _, w := range p.st.Witnessed {
		hb.Witnessed = append(hb.Witnessed, w)
	}
	if p.st.Checkpoint != nil {
		hb.CheckpointSeq = p.st.Checkpoint.Checkpoint.Seq
	}
	return hb
}

// Loops runs gossip heartbeats and coordinator heartbeats (every 2 s), anti-entropy
// digests (every 5 s, §9.3.2) and ledger pushes for items without a receipt.
func (p *Peer) Loops(ctx context.Context) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for n := 1; ; n++ {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		p.mu.Lock()
		off := p.labOffline
		if !off {
			if n%2 == 0 {
				p.publishLocked(gossip.Heartbeat, map[string]string{"peer_id": p.o.ID})
			}
			if n%5 == 0 {
				p.publishLocked(gossip.RevocationDigest, p.digestLocked())
				p.publishLocked(gossip.ManifestSeen, map[string]int64{"version": p.bundle().Manifest.Version})
			}
		}
		p.mu.Unlock()
		if off || n%2 != 0 {
			continue
		}
		for _, tp := range p.pending() {
			p.pushOnce(tp)
		}
		if p.o.Heartbeat != nil {
			c, cancel := context.WithTimeout(ctx, 2*time.Second)
			_ = p.o.Heartbeat(c, p.heartbeat())
			cancel()
		}
	}
}

// ---------------- lab-only inputs ----------------

// Lab sets a lab-only input flag. Effects are real: an "offline" peer really refuses
// every request and drops gossip; a "byzantine" peer really skips rules 1 and 2.
func (p *Peer) Lab(flag string) error {
	if !p.o.Lab {
		return errors.New("lab mode is off")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	switch flag {
	case "offline":
		p.labOffline = true
	case "online":
		p.labOffline = false
	case "byzantine":
		if !ByzantineCompiledIn {
			return errors.New("this binary was built without the 'lab' build tag: Byzantine behaviour is not available (rebuild with -tags lab)")
		}
		slog.Warn("LAB BUILD: peer will skip voting rules 1-2", "marker", LabBuildMarker)
		p.labEquivocate = true
	case "honest":
		p.labEquivocate = false
	default:
		return fmt.Errorf("unknown lab flag %q", flag)
	}
	if p.o.Transport != nil {
		p.o.Transport.SetMuted(p.labOffline)
	}
	slog.Warn("LAB flag set (simulated input)", "flag", flag, "simulated", true)
	return nil
}

func (p *Peer) Offline() bool { p.mu.Lock(); defer p.mu.Unlock(); return p.labOffline }

// Metrics renders Prometheus text format (monitoring only, never a decision input).
func (p *Peer) Metrics(w http.ResponseWriter) {
	p.mu.Lock()
	defer p.mu.Unlock()
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	keys := make([]string, 0, len(p.metrics))
	for k := range p.metrics {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(w, "reclaim_peer_%s_total{peer=%q} %d\n", k, p.o.ID, p.metrics[k])
	}
	fmt.Fprintf(w, "reclaim_peer_revocations{peer=%q} %d\n", p.o.ID, len(p.st.ERs))
	fmt.Fprintf(w, "reclaim_peer_votes{peer=%q} %d\n", p.o.ID, len(p.st.Votes))
	fmt.Fprintf(w, "reclaim_peer_verified_links{peer=%q} %d\n", p.o.ID, len(p.linksLocked()))
}
