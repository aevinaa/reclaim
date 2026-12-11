package coordinator

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"time"

	"github.com/phoenixmesh/phoenixmesh/internal/ea"
	"github.com/phoenixmesh/phoenixmesh/internal/lifecycle"
	"github.com/phoenixmesh/phoenixmesh/internal/proto"
	"github.com/phoenixmesh/phoenixmesh/internal/sig"
	"github.com/phoenixmesh/phoenixmesh/internal/token"
	"github.com/phoenixmesh/phoenixmesh/internal/verify"
)

// Action names and the permissions they require (§16.1).
const (
	ActDeclare = "declare"
	ActApprove = "approve"
	ActReject  = "reject"
	ActRevoke  = "revoke"
	ActIssuer  = "issuer-compromise"
)

var ErrForbidden = errors.New("forbidden")

type PrepareParams struct {
	IncidentType     string   `json:"incident_type,omitempty"`
	Summary          string   `json:"summary,omitempty"`
	EvidenceHashes   []string `json:"evidence_hashes,omitempty"`
	RequestsRecovery bool     `json:"requests_recovery,omitempty"`
	Permissions      []string `json:"permissions,omitempty"`
	CredentialTTL    int64    `json:"credential_ttl_seconds,omitempty"`
	EpochLifetime    int64    `json:"epoch_lifetime_seconds,omitempty"`
	IncidentID       string   `json:"incident_id,omitempty"`
	EpochID          string   `json:"epoch_id,omitempty"`
	Reason           string   `json:"reason,omitempty"`
	Kid              string   `json:"kid,omitempty"`
}

type Prepared struct {
	Action    string               `json:"action"`
	Request   proto.SigningRequest `json:"request"`
	Block     string               `json:"block"`
	Fields    any                  `json:"fields"`
	ExpiresAt string               `json:"expires_at"`
}

// operatorAllowedLocked evaluates operator.rego over the directory's roles for id (R6).
func (c *Coordinator) operatorAllowedLocked(id string, required []string, initiator string) error {
	o, ok := c.bundle().Directory.Find(id)
	if !ok {
		return fmt.Errorf("%w: operator %s not in the EA directory", ErrForbidden, id)
	}
	in := map[string]any{"operator": map[string]any{"id": o.ID, "roles": o.Roles, "status": o.Status}, "required": required,
		"initiator": initiator, "lab_mode": c.o.Lab}
	if !c.o.Allow("operator", in) {
		return fmt.Errorf("%w: operator.rego denied %v for %s", ErrForbidden, required, id)
	}
	return nil
}

// Prepare builds a canonical signing request. It changes no state.
func (c *Coordinator) Prepare(operator string, action string, p PrepareParams) (Prepared, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	b := c.bundle()
	now := c.o.Now()
	ts := proto.FormatTime(now)
	var (
		d       sig.Domain
		payload any
		req     []string
		ini     string
		life    = verify.MaxRequestLifetime
	)
	switch action {
	case ActDeclare:
		req = []string{"incident:declare"}
		t := p.IncidentType
		if t == "" {
			t = proto.IncidentRecovery
		}
		dec := proto.Declaration{IncidentID: randomID("INC"), IncidentType: t, Summary: strings.TrimSpace(p.Summary), Initiator: operator,
			EvidenceHashes: nonNil(p.EvidenceHashes), RequestsRecovery: p.RequestsRecovery, CreatedAt: ts, ExpiresAt: proto.FormatTime(now.Add(verify.MaxDeclarationLifetime))}
		if dec.Summary == "" {
			return Prepared{}, errors.New("summary is required")
		}
		if p.RequestsRecovery {
			req = append(req, "recovery:initiate")
			cp, err := b.CurrentCapsule("payment-api", now)
			if err != nil {
				return Prepared{}, err
			}
			if ok, ws := c.capsuleTrustedLocked(cp.CapsuleHash); !ok {
				return Prepared{}, fmt.Errorf("capsule %s is not trusted yet (witnessed by %v; needs 3)", cp.CapsuleHash[:12], ws)
			}
			perms := p.Permissions
			if len(perms) == 0 {
				perms = cp.AllowedActions
			}
			ttl := p.CredentialTTL
			if ttl == 0 {
				ttl = b.Trust.MaxCredentialTTLSec
			}
			el := p.EpochLifetime
			if el == 0 || el > b.Trust.MaxEpochLifetimeSec {
				el = b.Trust.MaxEpochLifetimeSec
			}
			dec.CapsuleHash, dec.MaxCredentialTTLSec, dec.EpochLifetimeSec = cp.CapsuleHash, ttl, el
			dec.Scope = &proto.Scope{Workloads: []string{cp.Workload}, Resources: append([]string(nil), b.Trust.ResourceNames...), Permissions: perms}
		}
		d, payload, life = sig.OpDeclaration, dec, verify.MaxDeclarationLifetime
	case ActApprove, ActReject:
		in := c.st.Incidents[p.IncidentID]
		if in == nil {
			return Prepared{}, errors.New("no such incident")
		}
		if in.Status != lifecycle.Declared {
			return Prepared{}, fmt.Errorf("incident is %s", in.Status)
		}
		ini = in.Declaration.Payload.Initiator
		req = []string{"recovery:approve"}
		dh := proto.Hash(in.Declaration.Payload)
		if action == ActApprove {
			dec := in.Declaration.Payload
			if !dec.RequestsRecovery || dec.Scope == nil {
				return Prepared{}, errors.New("this declaration does not request recovery")
			}
			el := time.Duration(dec.EpochLifetimeSec) * time.Second
			payload = proto.Approval{IncidentID: in.ID, DeclarationHash: dh, EpochID: randomID("EPOCH"), CapsuleHash: dec.CapsuleHash, Scope: *dec.Scope,
				Initiator: ini, Approver: operator, CreatedAt: ts, ExpiresAt: proto.FormatTime(now.Add(el))}
			d, life = sig.OpApproval, el
		} else {
			payload = proto.Rejection{IncidentID: in.ID, DeclarationHash: dh, Approver: operator, Reason: p.Reason, CreatedAt: ts, ExpiresAt: proto.FormatTime(now.Add(verify.MaxRequestLifetime))}
			d = sig.OpRejection
		}
	case ActRevoke:
		req = []string{"recovery:revoke"}
		in := c.incidentByEpochLocked(p.EpochID)
		if in == nil || in.Authorization == nil {
			return Prepared{}, errors.New("no such epoch")
		}
		if lifecycle.Terminal(in.Status) && in.Status != lifecycle.IssuerLost {
			return Prepared{}, fmt.Errorf("epoch is already %s", in.Status)
		}
		payload = proto.EpochRevocation{EpochID: in.EpochID, AuthorizationHash: in.Authorization.Hash(), IncidentID: in.ID, Reason: p.Reason,
			Revoker: operator, CreatedAt: ts, ExpiresAt: proto.FormatTime(now.Add(verify.MaxRequestLifetime))}
		d = sig.OpEpochRevocation
	case ActIssuer:
		req = []string{"issuer:declare-compromise"}
		if _, err := b.IAMKey(p.Kid); err != nil {
			return Prepared{}, err
		}
		payload = proto.IssuerCompromise{Issuer: "normal-iam", Kid: p.Kid, DistrustFrom: ts, Reason: p.Reason, EvidenceHashes: nonNil(p.EvidenceHashes),
			IncidentID: p.IncidentID, Analyst: operator, CreatedAt: ts, ExpiresAt: proto.FormatTime(now.Add(verify.MaxRequestLifetime))}
		d = sig.OpIssuerCompromise
	default:
		return Prepared{}, fmt.Errorf("unknown action %q", action)
	}
	if err := c.operatorAllowedLocked(operator, req, ini); err != nil {
		return Prepared{}, err
	}
	sr, err := proto.NewSigningRequest(d, payload)
	if err != nil {
		return Prepared{}, err
	}
	block, err := sr.Block()
	if err != nil {
		return Prepared{}, err
	}
	exp := now.Add(life)
	c.prepared[sr.PayloadHash] = prepared{Request: sr, Action: action, OperatorID: operator, Expires: exp}
	for k, v := range c.prepared {
		if now.After(v.Expires) {
			delete(c.prepared, k)
		}
	}
	return Prepared{Action: action, Request: sr, Block: block, Fields: payload, ExpiresAt: proto.FormatTime(exp)}, nil
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// Submit verifies an operator signature over a previously prepared request and applies it.
func (c *Coordinator) Submit(ctx context.Context, operator, action, requestHash, signatureBlock string) (any, error) {
	s, err := proto.ParseSignatureBlock(signatureBlock)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	pr, ok := c.prepared[requestHash]
	if !ok || pr.Action != action {
		c.mu.Unlock()
		return nil, errors.New("unknown or expired signing request; prepare it again")
	}
	if pr.OperatorID != operator || s.OperatorID != operator {
		c.mu.Unlock()
		return nil, fmt.Errorf("%w: the request was prepared for %s and must be signed and submitted by that operator", ErrForbidden, pr.OperatorID)
	}
	if s.PayloadHash != requestHash || s.Domain != pr.Request.Domain {
		c.mu.Unlock()
		return nil, errors.New("signature is for a different request or domain")
	}
	b := c.bundle()
	now := c.o.Now()
	if now.After(pr.Expires) {
		delete(c.prepared, requestHash)
		c.mu.Unlock()
		return nil, errors.New("signing request expired")
	}
	var out any
	switch action {
	case ActDeclare:
		var d proto.Declaration
		if err = decodeStrict(pr.Request.Payload, &d); err == nil {
			sd := proto.Signed[proto.Declaration]{Payload: d, Sig: s}
			if err = verify.Declaration(b, sd, now, true); err == nil {
				out, err = c.declareLocked(sd)
			}
		}
	case ActApprove:
		var a proto.Approval
		if err = decodeStrict(pr.Request.Payload, &a); err == nil {
			out, err = c.approveLocked(ctx, proto.Signed[proto.Approval]{Payload: a, Sig: s})
		}
	case ActReject:
		var r proto.Rejection
		if err = decodeStrict(pr.Request.Payload, &r); err == nil {
			out, err = c.rejectLocked(proto.Signed[proto.Rejection]{Payload: r, Sig: s})
		}
	case ActRevoke:
		var r proto.EpochRevocation
		if err = decodeStrict(pr.Request.Payload, &r); err == nil {
			sr := proto.Signed[proto.EpochRevocation]{Payload: r, Sig: s}
			if _, _, lerr := verify.Lifetime(r.CreatedAt, r.ExpiresAt, verify.MaxRequestLifetime, now, verify.DefaultSkew); lerr != nil {
				err = lerr
			} else {
				er := proto.ER{EpochID: r.EpochID, AuthorizationHash: r.AuthorizationHash, Source: proto.ERSourceOperator, Reason: r.Reason, Operator: &sr}
				out, err = c.acceptERLocked(er, "operator:"+operator)
			}
		}
	case ActIssuer:
		var ic proto.IssuerCompromise
		if err = decodeStrict(pr.Request.Payload, &ic); err == nil {
			sc := proto.Signed[proto.IssuerCompromise]{Payload: ic, Sig: s}
			if _, _, lerr := verify.Lifetime(ic.CreatedAt, ic.ExpiresAt, verify.MaxRequestLifetime, now, verify.DefaultSkew); lerr != nil {
				err = lerr
			} else {
				out, err = c.acceptIssuerLocked(sc, "operator:"+operator)
			}
		}
	default:
		err = fmt.Errorf("unknown action %q", action)
	}
	if err == nil {
		delete(c.prepared, requestHash)
	} else {
		c.auditLocked("SIGNED_ACTION_REFUSED", operator, false, map[string]any{"action": action, "reason": err.Error()})
	}
	c.mu.Unlock()
	if err == nil {
		go c.retryPushes(context.Background())
	}
	return out, err
}

func (c *Coordinator) declareLocked(sd proto.Signed[proto.Declaration]) (*Incident, error) {
	d := sd.Payload
	if _, exists := c.st.Incidents[d.IncidentID]; exists {
		return nil, errors.New("incident already declared")
	}
	in := &Incident{ID: d.IncidentID, Declaration: sd, Status: lifecycle.Declared, Votes: map[string]proto.SignedVote{}, VoteErrors: map[string]string{}, CreatedAt: d.CreatedAt}
	if !d.RequestsRecovery {
		in.Status = lifecycle.Recorded
	}
	c.persistIncidentLocked(in)
	c.auditLocked("INCIDENT_DECLARED", d.Initiator, false, map[string]any{"incident_id": d.IncidentID, "type": d.IncidentType, "requests_recovery": d.RequestsRecovery,
		"declaration_hash": proto.Hash(d), "signature_key": sd.Sig.KeyFingerprint})
	return in, nil
}

func (c *Coordinator) approveLocked(ctx context.Context, sa proto.Signed[proto.Approval]) (*Incident, error) {
	a := sa.Payload
	in := c.st.Incidents[a.IncidentID]
	if in == nil {
		return nil, errors.New("no such incident")
	}
	if in.Status != lifecycle.Declared {
		return nil, fmt.Errorf("incident is %s", in.Status)
	}
	b := c.bundle()
	now := c.o.Now()
	if err := verify.Approval(b, in.Declaration, sa, now, true); err != nil {
		return nil, err
	}
	pub, priv, err := sig.NewKey()
	if err != nil {
		return nil, err
	}
	dec := in.Declaration.Payload
	auth := proto.Authorization{EpochID: a.EpochID, IncidentID: in.ID, DeclarationHash: proto.Hash(dec), ApprovalHash: proto.Hash(a),
		TrustSnapshotHash: a.CapsuleHash, Workloads: a.Scope.Workloads, Resources: a.Scope.Resources, Permissions: a.Scope.Permissions,
		MaxCredentialTTLSec: dec.MaxCredentialTTLSec, CreatedAt: proto.FormatTime(now), ExpiresAt: a.ExpiresAt,
		IssuerPublicKey: sig.EncodePublic(pub), MembershipVersion: b.Manifest.Version}
	prop := proto.Proposal{Authorization: auth, Declaration: in.Declaration, Approval: sa}
	if err := verify.Authorization(b, prop, now, true); err != nil {
		return nil, err
	}
	if !c.o.Allow("recovery", recoveryInput(b, prop, now, c.capsuleWitnessedLocked(a.CapsuleHash))) {
		return nil, errors.New("recovery.rego denied the authorization")
	}
	c.issuers[a.EpochID] = issuerKey{priv: priv}
	in.Approval, in.EpochID, in.Authorization = &sa, a.EpochID, &auth
	if !c.transitionLocked(in, lifecycle.Approved, "approved by "+a.Approver) {
		return nil, errors.New("illegal transition")
	}
	c.auditLocked("RECOVERY_APPROVED", a.Approver, in.Simulated, map[string]any{"incident_id": in.ID, "epoch_id": a.EpochID, "approval_hash": proto.Hash(a),
		"authorization_hash": auth.Hash(), "signature_key": sa.Sig.KeyFingerprint})
	c.transitionLocked(in, lifecycle.Voting, "proposal published to peers")
	go c.collectVotes(context.Background(), in.ID)
	return in, nil
}

func (c *Coordinator) capsuleWitnessedLocked(h string) bool {
	ok, _ := c.capsuleTrustedLocked(h)
	return ok
}

func recoveryInput(b *ea.Bundle, p proto.Proposal, now time.Time, witnessed bool) map[string]any {
	a := p.Authorization
	cp, _ := b.Capsule(a.TrustSnapshotHash)
	cs, ce, _ := a.Window()
	ini, _ := b.Directory.Find(p.Declaration.Payload.Initiator)
	apr, _ := b.Directory.Find(p.Approval.Payload.Approver)
	return map[string]any{
		"declaration":                    map[string]any{"requests_recovery": p.Declaration.Payload.RequestsRecovery, "initiator": p.Declaration.Payload.Initiator},
		"approval":                       map[string]any{"approver": p.Approval.Payload.Approver},
		"initiator_permissions":          ea.Permissions(ini.Roles),
		"approver_permissions":           ea.Permissions(apr.Roles),
		"lifetime_seconds":               int64(ce.Sub(cs) / time.Second),
		"limits":                         map[string]any{"max_epoch_lifetime_seconds": b.Trust.MaxEpochLifetimeSec, "max_credential_ttl_seconds": b.Trust.MaxCredentialTTLSec},
		"authorization":                  map[string]any{"max_credential_ttl_seconds": a.MaxCredentialTTLSec, "permissions": a.Permissions, "workloads": a.Workloads},
		"capsule":                        map[string]any{"allowed_actions": cp.AllowedActions, "workload": cp.Workload},
		"capsule_witnessed":              witnessed,
		"conflicting_live_authorization": false,
		"now_unix":                       now.Unix(),
		"expires_unix":                   ce.Unix(),
	}
}

func (c *Coordinator) rejectLocked(sr proto.Signed[proto.Rejection]) (*Incident, error) {
	in := c.st.Incidents[sr.Payload.IncidentID]
	if in == nil {
		return nil, errors.New("no such incident")
	}
	if in.Status != lifecycle.Declared {
		return nil, fmt.Errorf("incident is %s", in.Status)
	}
	if err := verify.Rejection(c.bundle(), in.Declaration, sr, c.o.Now()); err != nil {
		return nil, err
	}
	in.Rejection = &sr
	c.transitionLocked(in, lifecycle.Rejected, "rejected by "+sr.Payload.Approver+": "+sr.Payload.Reason)
	return in, nil
}

// ---------------- revocation intake and tracking ----------------

func (c *Coordinator) trackLocked(h, kind, epoch, kid string, er *proto.ER, ic *proto.Signed[proto.IssuerCompromise]) *RevTrack {
	if t, ok := c.st.Tracks[h]; ok {
		return t
	}
	t := &RevTrack{Hash: h, Kind: kind, EpochID: epoch, Kid: kid, ER: er, Issuer: ic, Acks: map[string]AckSeen{}, CreatedAt: proto.FormatTime(c.o.Now())}
	_ = c.commitLocked("track", t)
	return c.st.Tracks[h]
}

// acceptERLocked verifies an ER, revokes the epoch and starts propagation.
func (c *Coordinator) acceptERLocked(er proto.ER, actor string) (*RevTrack, error) {
	if err := verify.ER(c.bundle(), er); err != nil {
		return nil, err
	}
	h := er.Hash()
	isNew := c.st.Tracks[h] == nil
	t := c.trackLocked(h, "epoch-revocation", er.EpochID, "", &er, nil)
	if in := c.incidentByEpochLocked(er.EpochID); in != nil && in.Authorization != nil && in.Authorization.Hash() == er.AuthorizationHash {
		if in.Status != lifecycle.Revoked && lifecycle.Allowed(in.Status, lifecycle.Revoked) {
			c.transitionLocked(in, lifecycle.Revoked, "epoch revocation ("+er.Source+"): "+er.Reason)
		}
		delete(c.issuers, er.EpochID)
	}
	if isNew {
		c.auditLocked("EPOCH_REVOKED", actor, false, map[string]any{"epoch_id": er.EpochID, "authorization_hash": er.AuthorizationHash, "source": er.Source, "revocation_hash": h})
	}
	return t, nil
}

func (c *Coordinator) acceptIssuerLocked(ic proto.Signed[proto.IssuerCompromise], actor string) (*RevTrack, error) {
	if err := verify.IssuerCompromise(c.bundle(), ic, c.o.Now()); err != nil {
		return nil, err
	}
	h := proto.Hash(ic)
	isNew := c.st.Tracks[h] == nil
	t := c.trackLocked(h, "issuer-compromise", "", ic.Payload.Kid, nil, &ic)
	if isNew {
		c.auditLocked("ISSUER_COMPROMISE_DECLARED", actor, false, map[string]any{"kid": ic.Payload.Kid, "reason": ic.Payload.Reason, "hash": h})
	}
	return t, nil
}

func (c *Coordinator) acceptEquivocationLocked(p proto.EquivocationProof, actor string) error {
	if err := verify.ER(c.bundle(), proto.ER{EpochID: p.AuthA.EpochID, AuthorizationHash: p.AuthA.Hash(), Source: proto.ERSourceEquivocation, Equivocation: &p}); err != nil {
		return err
	}
	if _, ok := c.st.Quarantine[p.PeerID]; !ok {
		_ = c.commitLocked("quarantine", p)
		c.auditLocked("PEER_QUARANTINED", actor, false, map[string]any{"peer": p.PeerID, "proof_hash": p.Hash(), "reason": "equivocation: signed two overlapping authorizations"})
	}
	for _, a := range []proto.Authorization{p.AuthA, p.AuthB} {
		pp := p
		_, _ = c.acceptERLocked(proto.ER{EpochID: a.EpochID, AuthorizationHash: a.Hash(), Source: proto.ERSourceEquivocation, Reason: "peer " + p.PeerID + " equivocated", Equivocation: &pp}, actor)
	}
	return nil
}

// retryPushes pushes every tracked statement to peers that have not acked and to the ledger until it receipts.
func (c *Coordinator) retryPushes(ctx context.Context) {
	c.mu.Lock()
	type job struct {
		t      *RevTrack
		peers  []string
		ledger bool
	}
	var jobs []job
	b := c.bundle()
	for _, t := range c.st.Tracks {
		j := job{t: t, ledger: t.Receipt == nil}
		if t.Kind == "epoch-revocation" {
			for _, p := range b.Manifest.Peers {
				if _, ok := t.Acks[p.ID]; !ok && p.Status == ea.StatusActive {
					j.peers = append(j.peers, p.ID)
				}
			}
		} else if t.Receipt == nil {
			for _, p := range b.Manifest.Peers {
				if p.Status == ea.StatusActive {
					j.peers = append(j.peers, p.ID)
				}
			}
		}
		if j.ledger || len(j.peers) > 0 {
			jobs = append(jobs, j)
		}
	}
	c.mu.Unlock()
	for _, j := range jobs {
		tp := proto.TrustPush{ER: j.t.ER, IssuerCompromise: j.t.Issuer}
		for _, id := range j.peers {
			cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
			ack, err := c.o.Peers.PushPeer(cctx, id, tp)
			cancel()
			if err == nil && j.t.Kind == "epoch-revocation" {
				c.mu.Lock()
				c.noteAckLocked(ack)
				c.mu.Unlock()
			}
		}
		if j.ledger {
			cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
			rc, err := c.o.Peers.PushLedger(cctx, tp)
			cancel()
			if err == nil {
				c.mu.Lock()
				c.noteReceiptLocked(rc)
				c.mu.Unlock()
			}
		}
	}
}

func (c *Coordinator) noteAckLocked(a proto.SignedAck) {
	t := c.st.Tracks[a.Ack.RevocationHash]
	if t == nil {
		return
	}
	if _, ok := t.Acks[a.Ack.PeerID]; ok {
		return
	}
	pub, _, err := c.bundle().Manifest.ActiveKey(a.Ack.PeerID)
	if err != nil || sig.Verify(pub, sig.PeerRevocationAck, a.Ack, a.Signature) != nil {
		return
	}
	t.Acks[a.Ack.PeerID] = AckSeen{Ack: a, ReceivedAt: proto.FormatTime(c.o.Now())}
	_ = c.commitLocked("track", t)
	c.broadcastLocked(map[string]any{"kind": "revocation", "hash": t.Hash})
}

func (c *Coordinator) noteReceiptLocked(rc proto.SignedReceipt) {
	t := c.st.Tracks[rc.Receipt.RevocationHash]
	if t == nil || t.Receipt != nil {
		return
	}
	pub, err := sig.DecodePublic(c.bundle().Trust.LedgerReceiptKey)
	if err != nil || sig.Verify(pub, sig.LedgerReceipt, rc.Receipt, rc.Signature) != nil {
		return
	}
	t.Receipt = &rc
	_ = c.commitLocked("track", t)
	c.auditLocked("LEDGER_RECEIPT", "ledger-service", false, map[string]any{"hash": t.Hash, "kind": t.Kind, "trust_seq": rc.Receipt.TrustSeq, "fence_txn_seq": rc.Receipt.FenceTxnSeq})
}

// Status of a tracked statement as the revoker must see it (§9.3.2 item 6).
const (
	RevPending    = "PENDING"
	RevAtLedger   = "EFFECTIVE AT LEDGER"
	RevPeerCommit = "EFFECTIVE (3-peer commit)"
	RevBFTCommit  = "EFFECTIVE, BYZANTINE-TOLERANT"
	DeltaRead     = 2 * time.Second
)

type RevStatus struct {
	Hash        string         `json:"hash"`
	Kind        string         `json:"kind"`
	EpochID     string         `json:"epoch_id,omitempty"`
	Kid         string         `json:"kid,omitempty"`
	Status      []string       `json:"status"`
	Acks        []string       `json:"acked_by"`
	Receipt     *proto.Receipt `json:"receipt,omitempty"`
	CreatedAt   string         `json:"created_at"`
	Explanation string         `json:"explanation"`
}

func (c *Coordinator) revStatusLocked(t *RevTrack) RevStatus {
	now := c.o.Now()
	rs := RevStatus{Hash: t.Hash, Kind: t.Kind, EpochID: t.EpochID, Kid: t.Kid, CreatedAt: t.CreatedAt}
	var times []time.Time
	for id, a := range t.Acks {
		rs.Acks = append(rs.Acks, id)
		if at, err := proto.ParseTime(a.ReceivedAt); err == nil {
			times = append(times, at)
		}
	}
	sort.Strings(rs.Acks)
	sort.Slice(times, func(i, j int) bool { return times[i].Before(times[j]) })
	if t.Receipt != nil {
		r := t.Receipt.Receipt
		rs.Receipt = &r
		rs.Status = append(rs.Status, RevAtLedger)
	}
	if t.Kind == "epoch-revocation" {
		// RECEIVED-at times have whole-second resolution; add 1 s to stay conservative.
		if len(times) >= 3 && now.Sub(times[2]) >= DeltaRead+time.Second {
			rs.Status = append(rs.Status, RevPeerCommit)
		}
		if len(times) >= 4 && now.Sub(times[3]) >= DeltaRead+time.Second {
			rs.Status = append(rs.Status, RevBFTCommit)
		}
	}
	if len(rs.Status) == 0 {
		rs.Status = []string{RevPending}
		rs.Explanation = "Not yet effective. The ledger may still accept until it holds the statement or enough peers do (eventual propagation)."
	} else {
		rs.Explanation = "Effective: no transaction under this " + map[string]string{"epoch-revocation": "epoch", "issuer-compromise": "issuer key"}[t.Kind] + " commits after this point."
	}
	return rs
}

// ---------------- peer heartbeat intake ----------------

type Heartbeat struct {
	PeerID        string                                 `json:"peer_id"`
	Links         []string                               `json:"verified_links"`
	Acks          []proto.SignedAck                      `json:"acks"`
	ERs           []proto.ER                             `json:"ers"`
	Equivocations []proto.EquivocationProof              `json:"equivocations"`
	Issuers       []proto.Signed[proto.IssuerCompromise] `json:"issuer_compromises"`
	Receipts      []proto.SignedReceipt                  `json:"receipts"`
	Votes         []struct {
		Authorization proto.Authorization `json:"authorization"`
		Vote          proto.SignedVote    `json:"vote"`
	} `json:"votes"`
	Witnessed     []proto.SignedWitness `json:"witnessed"`
	CheckpointSeq int64                 `json:"checkpoint_seq"`
	LabOffline    bool                  `json:"lab_offline"`
	LabByzantine  bool                  `json:"lab_byzantine"`
	NewerManifest int64                 `json:"newer_manifest_seen"`
}

func (c *Coordinator) Heartbeat(caller string, hb Heartbeat) error {
	if hb.PeerID != caller {
		return errors.New("heartbeat identity mismatch")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	l := c.live[caller]
	if l == nil {
		l = &peerLive{}
		c.live[caller] = l
	}
	l.Heartbeat, l.Links, l.LabOffline, l.LabByz, l.CheckpointSeq, l.NewerManifest = c.o.Now(), hb.Links, hb.LabOffline, hb.LabByzantine, hb.CheckpointSeq, hb.NewerManifest
	for _, p := range hb.Equivocations {
		_ = c.acceptEquivocationLocked(p, caller)
	}
	for _, er := range hb.ERs {
		if _, ok := c.st.Tracks[er.Hash()]; !ok {
			if _, err := c.acceptERLocked(er, caller); err != nil {
				slog.Debug("heartbeat ER rejected", "peer", caller, "err", err)
			}
		}
	}
	for _, ic := range hb.Issuers {
		if _, ok := c.st.Tracks[proto.Hash(ic)]; !ok {
			_, _ = c.acceptIssuerLocked(ic, caller)
		}
	}
	for _, a := range hb.Acks {
		if a.Ack.PeerID == caller {
			c.noteAckLocked(a)
		}
	}
	for _, r := range hb.Receipts {
		c.noteReceiptLocked(r)
	}
	for _, v := range hb.Votes {
		if in := c.incidentByEpochLocked(v.Vote.Vote.EpochID); in != nil && in.Authorization != nil && v.Vote.Vote.PeerID == caller &&
			in.Authorization.Hash() == v.Vote.Vote.AuthorizationHash {
			c.addVoteLocked(in, v.Vote)
		}
	}
	for _, w := range hb.Witnessed {
		if w.Witness.PeerID != caller {
			continue
		}
		if _, ok := c.st.Witnesses[w.Witness.CapsuleHash][caller]; ok {
			continue
		}
		pub, _, err := c.bundle().Manifest.ActiveKey(caller)
		if err == nil && sig.Verify(pub, sig.PeerCapsuleWitness, w.Witness, w.Signature) == nil {
			_ = c.commitLocked("witness", w)
		}
	}
	return nil
}

// ---------------- credentials (§9.4) ----------------

type CredentialRequest struct {
	Permissions []string `json:"permissions"`
	Evidence    struct {
		ImageDigest string `json:"image_digest"`
		ConfigHash  string `json:"config_hash"`
	} `json:"evidence"`
}

type CredentialResponse struct {
	Token     string `json:"token"`
	EpochID   string `json:"epoch_id"`
	ExpiresAt string `json:"expires_at"`
}

func (c *Coordinator) Credentials(caller string, cert *pkiCert, req CredentialRequest) (CredentialResponse, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	b := c.bundle()
	now := c.o.Now()
	role := ""
	var rolePerms []string
	for name, w := range b.Trust.Workloads {
		if w.Identity == caller {
			role, rolePerms = name, w.Permissions
		}
	}
	if role == "" {
		return CredentialResponse{}, fmt.Errorf("%w: %s has no workload role", ErrForbidden, caller)
	}
	var in *Incident
	for _, x := range c.sortedIncidentsLocked() {
		if lifecycle.Usable(x.Status) && x.Authorization != nil && contains(x.Authorization.Workloads, caller) {
			in = x
			break
		}
	}
	if in == nil {
		c.auditLocked("CREDENTIAL_DENIED", caller, false, map[string]any{"reason": "no usable epoch"})
		return CredentialResponse{}, fmt.Errorf("%w: no usable recovery epoch", ErrForbidden)
	}
	key, ok := c.issuers[in.EpochID]
	if !ok {
		return CredentialResponse{}, fmt.Errorf("%w: issuer key not held (ISSUER_LOST)", ErrForbidden)
	}
	a := in.Authorization
	cp, ok := b.Capsule(a.TrustSnapshotHash)
	if !ok || cp.Valid(now) != nil {
		return CredentialResponse{}, fmt.Errorf("%w: epoch capsule no longer valid", ErrForbidden)
	}
	evidenceOK := req.Evidence.ImageDigest == cp.ImageDigest && req.Evidence.ConfigHash == cp.ConfigHash
	input := map[string]any{"mode": "issue", "requested": req.Permissions, "role_permissions": rolePerms, "capsule_actions": cp.AllowedActions,
		"epoch_permissions": a.Permissions, "evidence_matches_capsule": evidenceOK}
	if !evidenceOK { // enforced in code as well as in workload.rego (defence in depth)
		c.auditLocked("CREDENTIAL_DENIED", caller, false, map[string]any{"epoch_id": in.EpochID, "reason": "evidence does not match the capsule"})
		return CredentialResponse{}, fmt.Errorf("%w: evidence does not match the EA-provenanced, peer-witnessed capsule", ErrForbidden)
	}
	for _, p := range req.Permissions {
		if !contains(rolePerms, p) || !contains(cp.AllowedActions, p) || !contains(a.Permissions, p) {
			c.auditLocked("CREDENTIAL_DENIED", caller, false, map[string]any{"epoch_id": in.EpochID, "requested": req.Permissions, "reason": "permission outside role ∩ capsule ∩ epoch"})
			return CredentialResponse{}, fmt.Errorf("%w: %s is outside role ∩ capsule ∩ epoch scope", ErrForbidden, p)
		}
	}
	if len(req.Permissions) == 0 {
		return CredentialResponse{}, fmt.Errorf("%w: no permissions requested", ErrForbidden)
	}
	if !c.o.Allow("workload", input) {
		reason := "workload.rego denied the request"
		if !evidenceOK {
			reason = "evidence does not match the EA-provenanced, peer-witnessed capsule"
		}
		c.auditLocked("CREDENTIAL_DENIED", caller, false, map[string]any{"epoch_id": in.EpochID, "requested": req.Permissions, "reason": reason})
		return CredentialResponse{}, fmt.Errorf("%w: %s", ErrForbidden, reason)
	}
	_, exp, _ := a.Window()
	ttl := time.Duration(a.MaxCredentialTTLSec) * time.Second
	if ttl > 120*time.Second {
		ttl = 120 * time.Second
	}
	end := now.Add(ttl)
	if end.After(exp) {
		end = exp
	}
	cl := token.Claims{Issuer: "reclaim-epoch:" + in.EpochID, Subject: caller, Audience: "ledger-service", ID: randomID("JTI"), IssuedAt: now.Unix(), NotBefore: now.Unix(),
		Expires: end.Unix(), Permissions: req.Permissions, EpochID: in.EpochID, AuthorizationHash: a.Hash(), CapsuleHash: a.TrustSnapshotHash,
		Cnf: &token.Confirmation{X5tS256: cert.Thumbprint}}
	tok, err := token.Sign(key.priv, "epoch:"+in.EpochID, cl)
	if err != nil {
		return CredentialResponse{}, err
	}
	in.Credentials++
	c.persistIncidentLocked(in)
	c.auditLocked("CREDENTIAL_ISSUED", caller, in.Simulated, map[string]any{"epoch_id": in.EpochID, "permissions": req.Permissions, "jti": cl.ID, "ttl_seconds": end.Unix() - now.Unix(), "cnf_bound": true})
	return CredentialResponse{Token: tok, EpochID: in.EpochID, ExpiresAt: proto.FormatTime(end)}, nil
}

// pkiCert carries the caller certificate thumbprint for cnf binding.
type pkiCert struct{ Thumbprint string }

func contains(xs []string, x string) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}

// Bundle returns the signed epoch bundle for the ledger.
func (c *Coordinator) Bundle(epoch string) (proto.Bundle, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	in := c.incidentByEpochLocked(epoch)
	if in == nil || in.Authorization == nil || in.Approval == nil {
		return proto.Bundle{}, errors.New("no such epoch")
	}
	bd := proto.Bundle{Authorization: *in.Authorization, Declaration: in.Declaration, Approval: *in.Approval}
	for _, v := range in.Votes {
		bd.Votes = append(bd.Votes, v)
	}
	sort.Slice(bd.Votes, func(i, j int) bool { return bd.Votes[i].Vote.PeerID < bd.Votes[j].Vote.PeerID })
	return bd, nil
}
