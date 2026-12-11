// Package coordinator orchestrates recovery (ARCHITECTURE_V2 §2): it stores
// incidents, prepares canonical signing requests, forwards proposals, collects
// votes, runs the epoch state machine, issues certificate-bound recovery
// credentials and writes the audit chain. It is not a source of truth: peers and
// the ledger verify everything it relays.
package coordinator

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"sync"
	"time"

	"github.com/phoenixmesh/phoenixmesh/internal/audit"
	"github.com/phoenixmesh/phoenixmesh/internal/ea"
	"github.com/phoenixmesh/phoenixmesh/internal/lifecycle"
	"github.com/phoenixmesh/phoenixmesh/internal/proto"
	"github.com/phoenixmesh/phoenixmesh/internal/sig"
	"github.com/phoenixmesh/phoenixmesh/internal/verify"
	"github.com/phoenixmesh/phoenixmesh/internal/wal"
)

// PeerClient is how the coordinator reaches peers and the ledger (mTLS in production).
type PeerClient interface {
	Propose(ctx context.Context, peer string, p proto.Proposal) (proto.SignedVote, error)
	Witness(ctx context.Context, peer, capsuleHash string) (proto.SignedWitness, error)
	Challenge(ctx context.Context, peer, nonce string) (proto.SignedChallengeResponse, error)
	Checkpoint(ctx context.Context, peer string, cp proto.Checkpoint) (proto.SignedCheckpointSig, error)
	Anchors(ctx context.Context, peer string) ([]audit.AnchoredCheckpoint, error)
	PushPeer(ctx context.Context, peer string, tp proto.TrustPush) (proto.SignedAck, error)
	PushLedger(ctx context.Context, tp proto.TrustPush) (proto.SignedReceipt, error)
	Lab(ctx context.Context, peer, flag string) error
}

type Options struct {
	Bundle   func() *ea.Bundle
	Allow    func(pkg string, input any) bool
	AuditKey ed25519.PrivateKey
	StateDir string
	Peers    PeerClient
	Lab      bool
	Now      func() time.Time
	Analyst  *Analyst
	// Lab hooks into other services (normal-iam, payment-api); nil outside lab mode.
	LabService func(ctx context.Context, target, action string) error
}

type peerLive struct {
	LastOK        time.Time
	LastErr       string
	Unverified    bool // the peer answered, but its signed evidence did not verify (J6: SUSPECT, not OFFLINE)
	Links         []string
	Heartbeat     time.Time
	LabOffline    bool
	LabByz        bool
	CheckpointSeq int64
	NewerManifest int64
}

type issuerKey struct {
	priv ed25519.PrivateKey
}

type Coordinator struct {
	o              Options
	log            *wal.Log
	mu             sync.Mutex
	st             *state
	live           map[string]*peerLive
	issuers        map[string]issuerKey // epoch -> issuer key (memory only, §12.4)
	prepared       map[string]prepared
	subs           map[chan []byte]struct{}
	denials        map[string]int
	metrics        map[string]int64
	lastCheckpoint time.Time
	eaSeen         ea.Versions // EA document versions already recorded in the audit chain
}

type prepared struct {
	Request    proto.SigningRequest
	Action     string
	OperatorID string
	Expires    time.Time
}

func New(o Options) (*Coordinator, error) {
	if o.Now == nil {
		o.Now = time.Now
	}
	l, rec, err := wal.Open(o.StateDir)
	if err != nil {
		return nil, err
	}
	st := newState()
	if rec.Snapshot != nil {
		if err := json.Unmarshal(rec.Snapshot, st); err != nil {
			l.Close()
			return nil, fmt.Errorf("%w: coordinator snapshot: %v", wal.ErrCorrupted, err)
		}
		if st.Incidents == nil {
			st.Incidents = map[string]*Incident{}
		}
		if st.Tracks == nil {
			st.Tracks = map[string]*RevTrack{}
		}
		if st.Witnesses == nil {
			st.Witnesses = map[string]map[string]proto.SignedWitness{}
		}
		if st.Quarantine == nil {
			st.Quarantine = map[string]proto.EquivocationProof{}
		}
		if st.Nonces == nil {
			st.Nonces = map[string]int64{}
		}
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
	c := &Coordinator{o: o, log: l, st: st, live: map[string]*peerLive{}, issuers: map[string]issuerKey{}, prepared: map[string]prepared{},
		subs: map[chan []byte]struct{}{}, denials: map[string]int{}, metrics: map[string]int64{}}
	c.mu.Lock()
	defer c.mu.Unlock()
	if rec.TailTruncated {
		c.auditLocked("STATE_TAIL_TRUNCATED", "coordinator", false, map[string]any{"dir": o.StateDir})
	}
	// Restart: issuer keys are not persisted, so live epochs cannot issue credentials (§12.3).
	for _, in := range c.sortedIncidentsLocked() {
		switch in.Status {
		case lifecycle.Authorized, lifecycle.Active, lifecycle.Degraded:
			c.transitionLocked(in, lifecycle.IssuerLost, "coordinator restarted; the epoch issuer key is never persisted")
		}
	}
	c.auditLocked("COORDINATOR_STARTED", "coordinator", false, map[string]any{"events": len(st.Events), "incidents": len(st.Incidents), "lab_mode": o.Lab})
	return c, nil
}

func (c *Coordinator) Close() error { return c.log.Close() }

func (c *Coordinator) bundle() *ea.Bundle { return c.o.Bundle() }

func (c *Coordinator) commitLocked(kind string, v any) error {
	d, err := json.Marshal(v)
	if err != nil {
		return err
	}
	r := record{K: kind, D: d}
	if err := c.log.Append(r); err != nil {
		return err
	}
	if err := c.st.apply(r); err != nil {
		return err
	}
	if c.log.Pending() > 5000 {
		if err := c.log.Snapshot(c.st); err != nil {
			slog.Error("snapshot failed", "err", err)
		}
	}
	return nil
}

// auditLocked appends one signed event; the event counts as written only after fsync.
func (c *Coordinator) auditLocked(typ, actor string, simulated bool, payload any) {
	var prev *audit.Event
	if n := len(c.st.Events); n > 0 {
		prev = &c.st.Events[n-1]
	}
	e, err := audit.Build(c.o.AuditKey, prev, typ, actor, simulated, payload, c.o.Now())
	if err != nil {
		slog.Error("audit event build failed", "type", typ, "err", err)
		return
	}
	if err := c.commitLocked("audit", e); err != nil {
		slog.Error("audit event not persisted", "type", typ, "err", err)
		return
	}
	c.broadcastLocked(map[string]any{"kind": "audit", "event": e})
}

func (c *Coordinator) persistIncidentLocked(in *Incident) {
	if err := c.commitLocked("incident", in); err != nil {
		slog.Error("incident not persisted", "id", in.ID, "err", err)
	}
	c.broadcastLocked(map[string]any{"kind": "incident", "incident_id": in.ID, "status": in.Status})
}

// transitionLocked is the only place that changes an incident status.
func (c *Coordinator) transitionLocked(in *Incident, to lifecycle.Status, reason string) bool {
	next, err := lifecycle.Transition(in.Status, to)
	if err != nil {
		slog.Warn("refused transition", "incident", in.ID, "err", err)
		return false
	}
	t := Transition{From: in.Status, To: next, At: proto.FormatTime(c.o.Now()), Reason: reason}
	in.History = append(in.History, t)
	in.Status = next
	c.persistIncidentLocked(in)
	c.auditLocked("EPOCH_TRANSITION", "coordinator", in.Simulated, map[string]any{"incident_id": in.ID, "epoch_id": in.EpochID, "from": t.From, "to": t.To, "reason": reason})
	return true
}

func (c *Coordinator) sortedIncidentsLocked() []*Incident {
	out := make([]*Incident, 0, len(c.st.Incidents))
	for _, in := range c.st.Incidents {
		out = append(out, in)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt > out[j].CreatedAt })
	return out
}

func (c *Coordinator) incidentByEpochLocked(epoch string) *Incident {
	for _, in := range c.st.Incidents {
		if in.EpochID == epoch && epoch != "" {
			return in
		}
	}
	return nil
}

func randomID(prefix string) string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return prefix + "-" + time.Now().UTC().Format("20060102") + "-" + hex.EncodeToString(b)
}

func (c *Coordinator) quarantinedLocked() map[string]bool {
	q := map[string]bool{}
	for id := range c.st.Quarantine {
		q[id] = true
	}
	return q
}

// eligibleLocked lists peers that may count now: manifest-eligible, not quarantined,
// and a valid signed challenge within the last 8 s (§6.2).
func (c *Coordinator) eligibleLocked() []string {
	b := c.bundle()
	now := c.o.Now()
	var out []string
	for _, p := range b.Manifest.Peers {
		if verify.Eligible(b, p.ID, c.quarantinedLocked()) != nil {
			continue
		}
		if l := c.live[p.ID]; l != nil && now.Sub(l.LastOK) <= 8*time.Second {
			out = append(out, p.ID)
		}
	}
	sort.Strings(out)
	return out
}

// ---------------- liveness ----------------

func (c *Coordinator) challengeAll(ctx context.Context) {
	b := c.bundle()
	var wg sync.WaitGroup
	for _, p := range b.Manifest.Peers {
		if p.Status != ea.StatusActive {
			continue
		}
		wg.Add(1)
		go func(entry ea.PeerEntry) {
			defer wg.Done()
			nonce := make([]byte, 16)
			_, _ = rand.Read(nonce)
			n := hex.EncodeToString(nonce)
			cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
			defer cancel()
			resp, err := c.o.Peers.Challenge(cctx, entry.ID, n)
			answered := err == nil
			if err == nil {
				pub, derr := sig.DecodePublic(entry.PublicKey)
				switch {
				case derr != nil:
					err = derr
				case resp.Response.Nonce != n || resp.Response.PeerID != entry.ID:
					err = errors.New("challenge response does not match")
				default:
					err = sig.Verify(pub, sig.PeerChallenge, resp.Response, resp.Signature)
				}
			}
			c.mu.Lock()
			defer c.mu.Unlock()
			l := c.live[entry.ID]
			if l == nil {
				l = &peerLive{}
				c.live[entry.ID] = l
			}
			if err != nil {
				l.LastErr, l.Unverified = err.Error(), answered
				return
			}
			l.LastOK, l.LastErr, l.Unverified, l.Links = c.o.Now(), "", false, resp.Response.VerifiedLinks
		}(p)
	}
	wg.Wait()
}

// ---------------- capsule witnessing ----------------

// ensureWitnessed asks every peer to witness the current capsule (idempotent at peers).
func (c *Coordinator) ensureWitnessed(ctx context.Context, capsuleHash string) {
	b := c.bundle()
	for _, p := range b.Manifest.Peers {
		if p.Status != ea.StatusActive || !p.Has(ea.CapWitness) {
			continue
		}
		c.mu.Lock()
		_, have := c.st.Witnesses[capsuleHash][p.ID]
		c.mu.Unlock()
		if have {
			continue
		}
		cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		w, err := c.o.Peers.Witness(cctx, p.ID, capsuleHash)
		cancel()
		if err != nil {
			continue
		}
		pub, err := sig.DecodePublic(p.PublicKey)
		if err != nil || sig.Verify(pub, sig.PeerCapsuleWitness, w.Witness, w.Signature) != nil || w.Witness.CapsuleHash != capsuleHash || w.Witness.PeerID != p.ID {
			continue
		}
		c.mu.Lock()
		if _, have := c.st.Witnesses[capsuleHash][p.ID]; !have {
			_ = c.commitLocked("witness", w)
			c.auditLocked("CAPSULE_WITNESSED", p.ID, false, map[string]any{"capsule_hash": capsuleHash})
		}
		c.mu.Unlock()
	}
}

// capsuleTrustedLocked: ≥ 3 witness signatures from ACTIVE, non-quarantined WITNESS peers (§10).
func (c *Coordinator) capsuleTrustedLocked(hash string) (bool, []string) {
	b := c.bundle()
	q := c.quarantinedLocked()
	var ws []string
	for id := range c.st.Witnesses[hash] {
		p, ok := b.Manifest.Peer(id)
		if ok && p.Status == ea.StatusActive && p.Has(ea.CapWitness) && !q[id] {
			ws = append(ws, id)
		}
	}
	sort.Strings(ws)
	cp, ok := b.Capsule(hash)
	return ok && cp.Valid(c.o.Now()) == nil && len(ws) >= ea.Threshold, ws
}

// ---------------- voting ----------------

func (c *Coordinator) proposalLocked(in *Incident) (proto.Proposal, bool) {
	if in.Authorization == nil || in.Approval == nil {
		return proto.Proposal{}, false
	}
	return proto.Proposal{Authorization: *in.Authorization, Declaration: in.Declaration, Approval: *in.Approval}, true
}

// collectVotes sends the proposal to every peer until 3 eligible votes or expiry.
func (c *Coordinator) collectVotes(ctx context.Context, incidentID string) {
	for attempt := 0; ; attempt++ {
		c.mu.Lock()
		in := c.st.Incidents[incidentID]
		if in == nil || in.Status != lifecycle.Voting {
			c.mu.Unlock()
			return
		}
		prop, _ := c.proposalLocked(in)
		_, exp, _ := in.Authorization.Window()
		if !c.o.Now().Before(exp) {
			c.transitionLocked(in, lifecycle.Failed, "approval expired before 3 votes")
			c.mu.Unlock()
			return
		}
		missing := []string{}
		for _, p := range c.bundle().Manifest.Peers {
			if _, ok := in.Votes[p.ID]; !ok && p.Status == ea.StatusActive && p.Has(ea.CapSigner) {
				missing = append(missing, p.ID)
			}
		}
		c.mu.Unlock()

		var wg sync.WaitGroup
		for _, id := range missing {
			wg.Add(1)
			go func(peer string) {
				defer wg.Done()
				cctx, cancel := context.WithTimeout(ctx, 6*time.Second)
				defer cancel()
				v, err := c.o.Peers.Propose(cctx, peer, prop)
				c.mu.Lock()
				defer c.mu.Unlock()
				if err != nil {
					in.VoteErrors[peer] = err.Error()
					c.persistIncidentLocked(in)
					return
				}
				c.addVoteLocked(in, v)
			}(id)
		}
		wg.Wait()
		c.mu.Lock()
		done := in.Status != lifecycle.Voting
		c.mu.Unlock()
		if done {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(3 * time.Second):
		}
	}
}

// addVoteLocked verifies and records a vote; 3 distinct eligible votes authorize the epoch.
func (c *Coordinator) addVoteLocked(in *Incident, v proto.SignedVote) {
	if in.Authorization == nil {
		return
	}
	if _, dup := in.Votes[v.Vote.PeerID]; dup {
		return
	}
	b := c.bundle()
	sigOK := verify.Vote(b, *in.Authorization, v) == nil
	pe, _ := b.Manifest.Peer(v.Vote.PeerID)
	if !sigOK || !c.o.Allow("peer", map[string]any{"peer": map[string]any{"status": pe.Status, "capabilities": pe.Capabilities},
		"quarantined": c.quarantinedLocked()[v.Vote.PeerID], "signature_valid": sigOK, "bound_to_authorization": sigOK}) {
		in.VoteErrors[v.Vote.PeerID] = "vote rejected: invalid or ineligible (peer.rego)"
		c.persistIncidentLocked(in)
		c.auditLocked("VOTE_REJECTED", v.Vote.PeerID, in.Simulated, map[string]any{"incident_id": in.ID, "epoch_id": in.EpochID})
		return
	}
	in.Votes[v.Vote.PeerID] = v
	delete(in.VoteErrors, v.Vote.PeerID)
	c.persistIncidentLocked(in)
	c.auditLocked("VOTE_RECORDED", v.Vote.PeerID, in.Simulated, map[string]any{"incident_id": in.ID, "epoch_id": in.EpochID, "authorization_hash": in.Authorization.Hash()})
	votes := make([]proto.SignedVote, 0, len(in.Votes))
	for _, x := range in.Votes {
		votes = append(votes, x)
	}
	signers, _ := verify.CountVotes(b, *in.Authorization, votes, c.quarantinedLocked())
	if in.Status == lifecycle.Voting && len(signers) >= ea.Threshold {
		if c.transitionLocked(in, lifecycle.Authorized, fmt.Sprintf("3 distinct valid votes: %v", signers)) {
			if _, ok := c.issuers[in.EpochID]; ok {
				c.transitionLocked(in, lifecycle.Active, "issuer key live; authorization verifiable by the ledger")
			} else {
				c.transitionLocked(in, lifecycle.IssuerLost, "issuer key not held by this coordinator process")
			}
		}
	}
}

// ---------------- periodic maintenance ----------------

// tick handles expiry, degraded/active and checkpoints.
func (c *Coordinator) tick(ctx context.Context) {
	c.mu.Lock()
	c.auditEAChangesLocked()
	now := c.o.Now()
	eligible := len(c.eligibleLocked())
	for _, in := range c.st.Incidents {
		switch in.Status {
		case lifecycle.Declared:
			if e, err := proto.ParseTime(in.Declaration.Payload.ExpiresAt); err == nil && !now.Before(e) {
				c.transitionLocked(in, lifecycle.Expired, "not approved within 15 minutes")
			}
		case lifecycle.Voting, lifecycle.Authorized, lifecycle.Active, lifecycle.Degraded, lifecycle.Approved:
			if in.Authorization != nil {
				if _, e, err := in.Authorization.Window(); err == nil && !now.Before(e) {
					c.transitionLocked(in, lifecycle.Expired, "epoch lifetime ended")
					delete(c.issuers, in.EpochID)
					continue
				}
			}
			if in.Status == lifecycle.Active && eligible < ea.Threshold {
				c.transitionLocked(in, lifecycle.Degraded, fmt.Sprintf("only %d eligible peers", eligible))
			} else if in.Status == lifecycle.Degraded && eligible >= ea.Threshold {
				c.transitionLocked(in, lifecycle.Active, "quorum restored")
			}
		}
	}
	for k, e := range c.st.Nonces {
		if now.Unix() > e+60 {
			delete(c.st.Nonces, k)
		}
	}
	c.flushDenialsLocked()
	n := len(c.st.Events)
	var lastSeq int64
	if len(c.st.Checkpoints) > 0 {
		lastSeq = c.st.Checkpoints[len(c.st.Checkpoints)-1].Checkpoint.Seq
	}
	due := n > 0 && int64(n) > lastSeq && (int64(n)-lastSeq >= audit.CheckpointEvery || now.Sub(c.lastCheckpoint) >= audit.CheckpointInterval)
	c.mu.Unlock()
	if due {
		c.checkpoint(ctx)
	}
}

// checkpoint publishes CHECKPOINT{seq, head, prev} and collects peer countersignatures (§11).
func (c *Coordinator) checkpoint(ctx context.Context) {
	c.mu.Lock()
	n := len(c.st.Events)
	if n == 0 {
		c.mu.Unlock()
		return
	}
	prev := ""
	if k := len(c.st.Checkpoints); k > 0 {
		prev = c.st.Checkpoints[k-1].Checkpoint.Hash()
	}
	cp := proto.Checkpoint{Seq: int64(n), HeadHash: c.st.Events[n-1].Hash, PrevCheckpointHash: prev, At: proto.FormatTime(c.o.Now())}
	c.lastCheckpoint = c.o.Now()
	peers := c.bundle().Manifest.Peers
	c.mu.Unlock()
	ac := audit.AnchoredCheckpoint{Checkpoint: cp}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, p := range peers {
		if p.Status != ea.StatusActive {
			continue
		}
		wg.Add(1)
		go func(id string) {
			defer wg.Done()
			cctx, cancel := context.WithTimeout(ctx, 4*time.Second)
			defer cancel()
			s, err := c.o.Peers.Checkpoint(cctx, id, cp)
			if err != nil {
				return
			}
			mu.Lock()
			ac.Sigs = append(ac.Sigs, s)
			mu.Unlock()
		}(p.ID)
	}
	wg.Wait()
	c.mu.Lock()
	defer c.mu.Unlock()
	anchoredBy := audit.AnchorSigners(c.bundle(), ac)
	_ = c.commitLocked("checkpoint", ac)
	c.broadcastLocked(map[string]any{"kind": "checkpoint", "seq": cp.Seq, "anchored_by": anchoredBy})
}

// Loops runs liveness challenges and maintenance until ctx ends.
func (c *Coordinator) Loops(ctx context.Context) {
	t := time.NewTicker(3 * time.Second)
	defer t.Stop()
	for {
		c.challengeAll(ctx)
		c.mu.Lock()
		capsule, err := c.bundle().CurrentCapsule("payment-api", c.o.Now())
		c.mu.Unlock()
		if err == nil {
			c.ensureWitnessed(ctx, capsule.CapsuleHash)
		}
		c.tick(ctx)
		c.retryPushes(ctx)
		if c.o.Analyst != nil {
			c.o.Analyst.Maybe(ctx, c)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// ---------------- denials → aggregated audit (DS1) ----------------

func (c *Coordinator) NoteDenial(caller, route, reason string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.denials[caller+" "+route]++
	c.metrics["denied_requests"]++
}

func (c *Coordinator) flushDenialsLocked() {
	if len(c.denials) == 0 || c.o.Now().Second() > 5 {
		return
	}
	summary := map[string]int{}
	for k, v := range c.denials {
		summary[k] = v
	}
	c.denials = map[string]int{}
	c.auditLocked("REJECTIONS_SUMMARY", "coordinator", false, map[string]any{"window": "1m", "counts": summary})
}

// ---------------- SSE fan-out ----------------

func (c *Coordinator) broadcastLocked(v any) {
	b, err := json.Marshal(v)
	if err != nil {
		return
	}
	for ch := range c.subs {
		select {
		case ch <- b:
		default:
		}
	}
}

func (c *Coordinator) subscribe() chan []byte {
	ch := make(chan []byte, 64)
	c.mu.Lock()
	c.subs[ch] = struct{}{}
	c.mu.Unlock()
	return ch
}

func (c *Coordinator) unsubscribe(ch chan []byte) {
	c.mu.Lock()
	delete(c.subs, ch)
	c.mu.Unlock()
}

// auditEAChangesLocked records every EA document version the coordinator loads,
// with the document hash (checklist B9, Q6). The first call after start records
// EA_DOCUMENTS_LOADED; later changes record one event per document type.
func (c *Coordinator) auditEAChangesLocked() {
	b := c.o.Bundle()
	if b == nil {
		return
	}
	v := b.Versions()
	if v == c.eaSeen {
		return
	}
	hashes := map[string]string{"manifest": proto.Hash(b.Manifest), "operators": proto.Hash(b.Directory), "trust": proto.Hash(b.Trust), "capsules": proto.Hash(b.Capsules)}
	if c.eaSeen == (ea.Versions{}) {
		c.auditLocked("EA_DOCUMENTS_LOADED", "ea", false, map[string]any{"versions": v, "hashes": hashes})
		c.eaSeen = v
		return
	}
	type change struct {
		typ, doc string
		from, to int64
	}
	for _, ch := range []change{
		{"MEMBERSHIP_CHANGED", "manifest", c.eaSeen.Manifest, v.Manifest},
		{"OPERATOR_DIRECTORY_CHANGED", "operators", c.eaSeen.Directory, v.Directory},
		{"TRUST_CONFIG_CHANGED", "trust", c.eaSeen.Trust, v.Trust},
		{"CAPSULES_CHANGED", "capsules", c.eaSeen.Capsules, v.Capsules},
	} {
		if ch.from != ch.to {
			c.auditLocked(ch.typ, "ea", false, map[string]any{"document": ch.doc, "from_version": ch.from, "to_version": ch.to, "document_hash": hashes[ch.doc]})
		}
	}
	c.eaSeen = v
}
