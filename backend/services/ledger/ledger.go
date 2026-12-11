// Package ledger is the resource service and enforcement point (ARCHITECTURE_V2
// §9.2–§9.5). It independently verifies every credential, the authorization
// quorum, approvals, issuer trust and live revocation status, and serializes
// transaction commits against trust-state writes with the trust fence.
package ledger

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/phoenixmesh/phoenixmesh/internal/ea"
	"github.com/phoenixmesh/phoenixmesh/internal/proto"
	"github.com/phoenixmesh/phoenixmesh/internal/sig"
	"github.com/phoenixmesh/phoenixmesh/internal/token"
	"github.com/phoenixmesh/phoenixmesh/internal/verify"
	"github.com/phoenixmesh/phoenixmesh/internal/wal"
)

const (
	DeltaRead     = 2 * time.Second        // max statement age at commit (§9.5.2 step 4)
	StatusTimeout = 500 * time.Millisecond // per-peer status query
	ReadQuorum    = 3
	MaxRetries    = 2
)

// PeerAPI is how the ledger reaches peers and the coordinator (mTLS in production).
type PeerAPI interface {
	Status(ctx context.Context, peer string, req proto.StatusRequest) (proto.SignedStatement, error)
	Digest(ctx context.Context, peer string) ([]string, error)
	Items(ctx context.Context, peer string, hashes []string) (Items, error)
	Bundle(ctx context.Context, epoch string) (proto.Bundle, error)
}

type Items struct {
	ERs     []proto.ER                             `json:"ers,omitempty"`
	Equivs  []proto.EquivocationProof              `json:"equivocations,omitempty"`
	Issuers []proto.Signed[proto.IssuerCompromise] `json:"issuer_compromises,omitempty"`
}

type Options struct {
	Bundle     func() *ea.Bundle
	Allow      func(pkg string, input any) bool
	ReceiptKey ed25519.PrivateKey
	TrustDir   string
	Store      Store
	Peers      PeerAPI
	Now        func() time.Time // wall clock (token and epoch expiry)
}

// trustRecord is one fsynced trust-state write. Receipt fields are fixed at write time,
// so a receipt re-issued after a crash is identical (G-T5).
type trustRecord struct {
	Kind        string                                `json:"kind"` // epoch-revocation | equivocation | issuer-compromise
	Hash        string                                `json:"hash"`
	EpochID     string                                `json:"epoch_id,omitempty"`
	ER          *proto.ER                             `json:"er,omitempty"`
	Equiv       *proto.EquivocationProof              `json:"equivocation,omitempty"`
	Issuer      *proto.Signed[proto.IssuerCompromise] `json:"issuer_compromise,omitempty"`
	TrustSeq    int64                                 `json:"trust_seq"`
	FenceTxnSeq int64                                 `json:"fence_txn_seq"`
	ReceivedAt  string                                `json:"received_at"`
}

type Ledger struct {
	o     Options
	fence sync.RWMutex // commits: shared; trust writes: exclusive (§9.5.2)
	tlog  *wal.Log

	tmu        sync.RWMutex // guards the maps below (always taken inside/after the fence)
	records    map[string]trustRecord
	revokedH   map[string]string // authorization hash -> record hash
	distrusted map[string]string // kid -> record hash
	quarantine map[string]string // peer -> proof hash
	trustSeq   int64

	bmu     sync.Mutex
	bundles map[string]proto.Bundle
	metrics sync.Map
}

func New(o Options) (*Ledger, error) {
	if o.Now == nil {
		o.Now = time.Now
	}
	l, rec, err := wal.Open(o.TrustDir)
	if err != nil {
		return nil, err
	}
	lg := &Ledger{o: o, tlog: l, records: map[string]trustRecord{}, revokedH: map[string]string{}, distrusted: map[string]string{},
		quarantine: map[string]string{}, bundles: map[string]proto.Bundle{}}
	var recs []trustRecord
	if rec.Snapshot != nil {
		if err := json.Unmarshal(rec.Snapshot, &recs); err != nil {
			l.Close()
			return nil, fmt.Errorf("%w: ledger trust snapshot", wal.ErrCorrupted)
		}
	}
	for _, r := range rec.Records {
		var t trustRecord
		if err := json.Unmarshal(r, &t); err != nil {
			l.Close()
			return nil, fmt.Errorf("%w: ledger trust record", wal.ErrCorrupted)
		}
		recs = append(recs, t)
	}
	for _, t := range recs {
		lg.index(t)
	}
	slog.Info("trust store loaded before listener", "records", len(recs), "trust_seq", lg.trustSeq)
	return lg, nil
}

func (l *Ledger) Close() error { return l.tlog.Close() }

func (l *Ledger) index(t trustRecord) {
	l.records[t.Hash] = t
	if t.TrustSeq > l.trustSeq {
		l.trustSeq = t.TrustSeq
	}
	switch t.Kind {
	case "epoch-revocation":
		l.revokedH[t.ER.AuthorizationHash] = t.Hash
	case "equivocation":
		l.quarantine[t.Equiv.PeerID] = t.Hash
		l.revokedH[t.Equiv.AuthA.Hash()] = t.Hash
		l.revokedH[t.Equiv.AuthB.Hash()] = t.Hash
	case "issuer-compromise":
		l.distrusted[t.Issuer.Payload.Kid] = t.Hash
	}
}

func (l *Ledger) inc(name string) {
	v, _ := l.metrics.LoadOrStore(name, new(int64))
	p := v.(*int64)
	l.tmu.Lock()
	*p++
	l.tmu.Unlock()
}

// ---------------- trust writes (exclusive fence) ----------------

// Ingest verifies a trust-restricting statement (outside the fence), then records it
// under the exclusive fence and returns a signed receipt.
func (l *Ledger) Ingest(tp proto.TrustPush) (proto.SignedReceipt, error) {
	b := l.o.Bundle()
	now := l.o.Now()
	rec := trustRecord{}
	switch {
	case tp.ER != nil:
		if err := verify.ER(b, *tp.ER); err != nil {
			return proto.SignedReceipt{}, err
		}
		er := *tp.ER
		rec = trustRecord{Kind: "epoch-revocation", Hash: er.Hash(), EpochID: er.EpochID, ER: &er}
		if er.Equivocation != nil {
			// The proof also quarantines the signer: record it separately (§8.4).
			if _, err := l.Ingest(proto.TrustPush{Equivocation: er.Equivocation}); err != nil {
				return proto.SignedReceipt{}, err
			}
		}
	case tp.Equivocation != nil:
		if err := verify.Equivocation(b, *tp.Equivocation); err != nil {
			return proto.SignedReceipt{}, err
		}
		eq := *tp.Equivocation
		rec = trustRecord{Kind: "equivocation", Hash: eq.Hash(), EpochID: eq.AuthA.EpochID, Equiv: &eq}
	case tp.IssuerCompromise != nil:
		if err := verify.IssuerCompromise(b, *tp.IssuerCompromise, now); err != nil {
			return proto.SignedReceipt{}, err
		}
		ic := *tp.IssuerCompromise
		rec = trustRecord{Kind: "issuer-compromise", Hash: proto.Hash(ic), Issuer: &ic}
	default:
		return proto.SignedReceipt{}, errors.New("empty trust push")
	}
	// De-duplicate before the fence (DS7): an existing record yields the same receipt.
	l.tmu.RLock()
	existing, ok := l.records[rec.Hash]
	l.tmu.RUnlock()
	if ok {
		return l.receipt(existing)
	}
	failpoint("ingest:before-fence")
	l.fence.Lock()
	l.tmu.RLock()
	existing, ok = l.records[rec.Hash]
	l.tmu.RUnlock()
	if ok {
		l.fence.Unlock()
		return l.receipt(existing)
	}
	fence, err := l.o.Store.MaxSeq(context.Background())
	if err != nil {
		l.fence.Unlock()
		return proto.SignedReceipt{}, err
	}
	rec.TrustSeq, rec.FenceTxnSeq, rec.ReceivedAt = l.trustSeq+1, fence, proto.FormatTime(now)
	if err := l.tlog.Append(rec); err != nil { // fsync before the receipt exists
		l.fence.Unlock()
		return proto.SignedReceipt{}, err
	}
	l.tmu.Lock()
	l.index(rec)
	l.tmu.Unlock()
	l.fence.Unlock()
	failpoint("ingest:after-fsync-before-receipt")
	slog.Warn("trust state restricted", "kind", rec.Kind, "hash", rec.Hash, "trust_seq", rec.TrustSeq, "fence_txn_seq", rec.FenceTxnSeq)
	return l.receipt(rec)
}

func (l *Ledger) receipt(r trustRecord) (proto.SignedReceipt, error) {
	rc := proto.Receipt{RevocationHash: r.Hash, EpochID: r.EpochID, Kind: r.Kind, ReceivedAt: r.ReceivedAt, TrustSeq: r.TrustSeq, FenceTxnSeq: r.FenceTxnSeq}
	s, err := sig.Sign(l.o.ReceiptKey, sig.LedgerReceipt, rc)
	return proto.SignedReceipt{Receipt: rc, Signature: s}, err
}

// ---------------- transactions (§9.5.2) ----------------

type TxnRequest struct {
	Action   string `json:"action"`
	Resource string `json:"resource"`
	Amount   int64  `json:"amount_cents"`
	Memo     string `json:"memo"`
}

// Rejection is a typed refusal with an HTTP status.
type Rejection struct {
	Code   int
	Reason string
}

func (r *Rejection) Error() string { return r.Reason }

func reject(code int, f string, a ...any) error {
	return &Rejection{Code: code, Reason: fmt.Sprintf(f, a...)}
}

type Caller struct {
	Identity   string
	Thumbprint string
}

type credCheck struct {
	kind   string // normal | recovery
	kid    string
	claims token.Claims
	auth   *proto.Authorization
	bundle *proto.Bundle
	nonces []time.Time // monotonic generation times of the LIVE statements used
}

func requestHash(req TxnRequest) string { return proto.Hash(req) }

// Process runs one transaction request. It returns the committed Txn (or the original
// one for a repeated Idempotency-Key), or a *Rejection.
func (l *Ledger) Process(ctx context.Context, c Caller, bearer, idemKey string, req TxnRequest) (Txn, bool, error) {
	if len(idemKey) < 8 || len(idemKey) > 128 {
		return Txn{}, false, reject(400, "Idempotency-Key header (8–128 characters) is required")
	}
	if req.Action != "ledger:write" || req.Amount <= 0 || req.Amount > 1_000_000_00 || len(req.Memo) > 200 {
		return Txn{}, false, reject(400, "invalid transaction: action must be ledger:write and amount 1..100000000 cents")
	}
	b := l.o.Bundle()
	if !contains(b.Trust.ResourceNames, req.Resource) {
		return Txn{}, false, reject(400, "unknown resource %q", req.Resource)
	}
	rh := requestHash(req)
	// Step 1 (no lock): idempotency, credential and bundle pre-checks.
	if prev, err := l.o.Store.ByKey(ctx, c.Identity, idemKey); err != nil {
		return Txn{}, false, err
	} else if prev != nil {
		if prev.RequestHash != rh {
			return Txn{}, false, reject(409, "Idempotency-Key reused with a different request")
		}
		return *prev, true, nil // G-T4: the original outcome
	}
	cc, err := l.precheck(ctx, b, c, bearer, req)
	if err != nil {
		return Txn{}, false, err
	}
	for attempt := 0; ; attempt++ {
		// Step 2 (no lock): read 3 nonce-bound statements for recovery credentials.
		if cc.kind == "recovery" {
			if err := l.readStatus(ctx, b, cc); err != nil {
				return Txn{}, false, err
			}
		}
		failpoint("txn:after-status-read")
		// Steps 3–5: shared fence, re-check, commit.
		t, retry, err := l.commit(ctx, c, idemKey, rh, req, cc)
		if !retry {
			return t, false, err
		}
		if attempt >= MaxRetries {
			return Txn{}, false, reject(503, "revocation status unavailable: statements too old after %d retries", MaxRetries)
		}
	}
}

func (l *Ledger) precheck(ctx context.Context, b *ea.Bundle, c Caller, bearer string, req TxnRequest) (*credCheck, error) {
	role, rolePerms := "", []string(nil)
	for name, w := range b.Trust.Workloads {
		if w.Identity == c.Identity {
			role, rolePerms = name, w.Permissions
		}
	}
	if role == "" {
		return nil, reject(403, "%s has no workload role", c.Identity)
	}
	kid, _, err := token.Parse(bearer)
	if err != nil {
		return nil, reject(401, "%v", err)
	}
	skew := time.Duration(b.Trust.ClockSkewSec) * time.Second
	now := l.o.Now()
	if !strings.HasPrefix(kid, "epoch:") {
		pub, err := b.IAMKey(kid)
		if err != nil {
			return nil, reject(401, "%v", err)
		}
		if l.isDistrusted(kid) {
			l.inc("rejected_distrusted_issuer")
			return nil, reject(403, "issuer distrusted: normal-IAM key %s was declared compromised (rejected regardless of iat)", kid)
		}
		cl, err := token.Verify(bearer, pub, "ledger-service", now, skew)
		if err != nil {
			return nil, reject(401, "%v", err)
		}
		if cl.Subject != c.Identity || cl.Kid != "" && cl.Kid != kid {
			return nil, reject(403, "token subject does not match the mTLS identity")
		}
		if !l.o.Allow("workload", map[string]any{"mode": "request", "credential": "normal", "action": req.Action, "role_permissions": rolePerms,
			"token_permissions": cl.Permissions}) {
			return nil, reject(403, "workload.rego denied %s for %s", req.Action, c.Identity)
		}
		return &credCheck{kind: "normal", kid: kid, claims: cl}, nil
	}
	// Recovery credential.
	epoch := strings.TrimPrefix(kid, "epoch:")
	bd, err := l.bundleFor(ctx, epoch)
	if err != nil {
		return nil, reject(403, "epoch bundle unavailable: %v", err)
	}
	if _, err := verify.Bundle(b, bd, l.quarantined(), now); err != nil {
		return nil, reject(403, "authorization bundle invalid: %v", err)
	}
	a := bd.Authorization
	issuer, _ := sig.DecodePublic(a.IssuerPublicKey)
	cl, err := token.Verify(bearer, issuer, "ledger-service", now, skew)
	if err != nil {
		return nil, reject(401, "%v", err)
	}
	switch {
	case cl.EpochID != epoch || cl.AuthorizationHash != a.Hash() || cl.CapsuleHash != a.TrustSnapshotHash:
		return nil, reject(403, "token is not bound to this authorization")
	case cl.Subject != c.Identity:
		return nil, reject(403, "token subject does not match the mTLS identity")
	case cl.Cnf == nil || cl.Cnf.X5tS256 != c.Thumbprint:
		l.inc("rejected_cnf_mismatch")
		return nil, reject(403, "certificate-bound token presented with a different client certificate (cnf mismatch)")
	case cl.Expires-cl.IssuedAt > 120:
		return nil, reject(403, "recovery token TTL exceeds 120 s")
	}
	if _, e, _ := a.Window(); time.Unix(cl.Expires, 0).After(e) {
		return nil, reject(403, "token outlives its epoch")
	}
	cp, ok := b.Capsule(a.TrustSnapshotHash)
	if !ok {
		return nil, reject(403, "epoch capsule unknown")
	}
	if !l.o.Allow("workload", map[string]any{"mode": "request", "credential": "recovery", "action": req.Action, "resource": req.Resource,
		"role_permissions": rolePerms, "token_permissions": cl.Permissions, "capsule_actions": cp.AllowedActions,
		"epoch_permissions": a.Permissions, "epoch_resources": a.Resources}) {
		return nil, reject(403, "workload.rego denied %s on %s", req.Action, req.Resource)
	}
	if h := l.revokedHash(a.Hash()); h != "" {
		return nil, reject(403, "epoch revoked (revocation %s)", h[:12])
	}
	return &credCheck{kind: "recovery", kid: kid, claims: cl, auth: &a, bundle: &bd}, nil
}

func (l *Ledger) bundleFor(ctx context.Context, epoch string) (proto.Bundle, error) {
	l.bmu.Lock()
	bd, ok := l.bundles[epoch]
	l.bmu.Unlock()
	if ok {
		return bd, nil
	}
	cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	bd, err := l.o.Peers.Bundle(cctx, epoch)
	if err != nil {
		return bd, err
	}
	l.bmu.Lock()
	l.bundles[epoch] = bd // immutable and signature-verified on every use
	l.bmu.Unlock()
	return bd, nil
}

func nonce() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// readStatus queries every ACTIVE peer in parallel (random order, 500 ms each) and
// requires ≥ 3 valid LIVE statements and no verifiable revocation in any statement.
func (l *Ledger) readStatus(ctx context.Context, b *ea.Bundle, cc *credCheck) error {
	a := cc.auth
	h := a.Hash()
	peers := []string{}
	q := l.quarantined()
	for _, p := range b.Manifest.Peers {
		if verify.Eligible(b, p.ID, nil) == nil && !q[p.ID] {
			peers = append(peers, p.ID)
		}
	}
	shuffle(peers)
	type res struct {
		peer string
		n    string
		at   time.Time
		s    proto.SignedStatement
		err  error
	}
	out := make(chan res, len(peers))
	for _, id := range peers {
		go func(id string) {
			n := nonce()
			at := time.Now() // monotonic reading: used only for the Δ_read age check
			cctx, cancel := context.WithTimeout(ctx, StatusTimeout)
			defer cancel()
			s, err := l.o.Peers.Status(cctx, id, proto.StatusRequest{EpochID: a.EpochID, AuthorizationHash: h, Nonce: n})
			out <- res{peer: id, n: n, at: at, s: s, err: err}
		}(id)
	}
	var live []time.Time
	var revoked []string
	for range peers {
		r := <-out
		if r.err != nil {
			continue
		}
		if r.s.Statement.PeerID != r.peer {
			continue
		}
		if err := verify.Statement(b, r.s, r.n, a.EpochID, h, l.o.Now()); err != nil {
			l.inc("status_invalid")
			continue
		}
		st := r.s.Statement
		for _, er := range st.Revocations {
			if er.AuthorizationHash == h {
				if _, err := l.Ingest(proto.TrustPush{ER: &er}); err == nil {
					revoked = append(revoked, er.Hash())
				}
			}
		}
		for _, eq := range st.Equivocations {
			if _, err := l.Ingest(proto.TrustPush{Equivocation: &eq}); err == nil && (eq.AuthA.Hash() == h || eq.AuthB.Hash() == h) {
				revoked = append(revoked, eq.Hash())
			}
		}
		switch st.State {
		case proto.StateLive:
			live = append(live, r.at)
		case proto.StateRevoked:
			if len(st.Revocations) == 0 && len(st.Equivocations) == 0 {
				l.inc("bare_revoked_statement")
				slog.Warn("peer answered REVOKED without verifiable evidence; counted as not LIVE", "peer", r.peer)
			}
		}
	}
	if len(revoked) > 0 {
		return reject(403, "epoch revoked (learned from peer status: %s)", revoked[0][:12])
	}
	if len(live) < ReadQuorum {
		l.inc("status_unavailable")
		return reject(503, "revocation status unavailable: %d valid LIVE statements, need %d (fail closed)", len(live), ReadQuorum)
	}
	sort.Slice(live, func(i, j int) bool { return live[i].After(live[j]) })
	cc.nonces = live[:ReadQuorum] // the 3 freshest
	return nil
}

// commit implements steps 3–5 under the shared fence. retry=true means the status
// statements aged beyond Δ_read and must be read again.
func (l *Ledger) commit(ctx context.Context, c Caller, key, rh string, req TxnRequest, cc *credCheck) (Txn, bool, error) {
	l.fence.RLock()
	defer l.fence.RUnlock()
	failpoint("txn:inside-fence-before-commit")
	b := l.o.Bundle()
	now := l.o.Now()
	if cc.kind == "normal" {
		if l.isDistrusted(cc.kid) {
			l.inc("rejected_in_fence")
			return Txn{}, false, reject(403, "issuer distrusted: normal-IAM key %s was declared compromised", cc.kid)
		}
	} else {
		h := cc.auth.Hash()
		if rh := l.revokedHash(h); rh != "" {
			l.inc("rejected_in_fence")
			return Txn{}, false, reject(403, "epoch revoked (revocation %s)", rh[:12])
		}
		if signers, _ := verify.CountVotes(b, *cc.auth, cc.bundle.Votes, l.quarantined()); len(signers) < ea.Threshold {
			return Txn{}, false, reject(403, "epoch has fewer than 3 countable signers after quarantine")
		}
		for _, t := range cc.nonces {
			if time.Since(t) > DeltaRead {
				return Txn{}, true, nil
			}
		}
		if _, e, _ := cc.auth.Window(); !now.Before(e) {
			return Txn{}, false, reject(403, "epoch expired")
		}
	}
	skew := time.Duration(b.Trust.ClockSkewSec) * time.Second
	if now.Unix() > cc.claims.Expires+int64(skew/time.Second) {
		return Txn{}, false, reject(401, "token expired")
	}
	l.tmu.RLock()
	ts := l.trustSeq
	l.tmu.RUnlock()
	t := Txn{Caller: c.Identity, IdempotencyKey: key, RequestHash: rh, Credential: cc.kind, EpochID: cc.claims.EpochID, Kid: cc.kid,
		Action: req.Action, Resource: req.Resource, Amount: req.Amount, Memo: req.Memo, TrustSeq: ts, CommittedAt: proto.FormatTime(now)}
	seq, err := l.o.Store.Insert(ctx, t)
	if errors.Is(err, ErrDuplicateKey) {
		prev, perr := l.o.Store.ByKey(ctx, c.Identity, key)
		if perr == nil && prev != nil && prev.RequestHash == rh {
			return *prev, false, nil
		}
		return Txn{}, false, reject(409, "Idempotency-Key reused with a different request")
	}
	if err != nil {
		return Txn{}, false, err
	}
	t.Seq = seq
	l.inc("committed_" + cc.kind)
	return t, false, nil
}

func (l *Ledger) isDistrusted(kid string) bool {
	l.tmu.RLock()
	defer l.tmu.RUnlock()
	_, ok := l.distrusted[kid]
	return ok
}

func (l *Ledger) revokedHash(authHash string) string {
	l.tmu.RLock()
	defer l.tmu.RUnlock()
	return l.revokedH[authHash]
}

func (l *Ledger) quarantined() map[string]bool {
	l.tmu.RLock()
	defer l.tmu.RUnlock()
	q := map[string]bool{}
	for k := range l.quarantine {
		q[k] = true
	}
	return q
}

// ---------------- anti-entropy pull (§9.3.2 item 5) ----------------

func (l *Ledger) trustHashes() map[string]bool {
	l.tmu.RLock()
	defer l.tmu.RUnlock()
	out := map[string]bool{}
	for h, r := range l.records {
		switch r.Kind {
		case "epoch-revocation":
			out["er:"+h] = true
		case "equivocation":
			out["eq:"+h] = true
		case "issuer-compromise":
			out["ic:"+h] = true
		}
	}
	return out
}

// Pull fetches missing trust items from one random peer.
func (l *Ledger) Pull(ctx context.Context) {
	b := l.o.Bundle()
	var peers []string
	for _, p := range b.Manifest.Peers {
		if p.Status == ea.StatusActive {
			peers = append(peers, p.ID)
		}
	}
	if len(peers) == 0 {
		return
	}
	shuffle(peers)
	cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	hashes, err := l.o.Peers.Digest(cctx, peers[0])
	if err != nil {
		return
	}
	have := l.trustHashes()
	var missing []string
	for _, h := range hashes {
		if !have[h] {
			missing = append(missing, h)
		}
	}
	if len(missing) == 0 {
		return
	}
	it, err := l.o.Peers.Items(cctx, peers[0], missing)
	if err != nil {
		return
	}
	for i := range it.ERs {
		_, _ = l.Ingest(proto.TrustPush{ER: &it.ERs[i]})
	}
	for i := range it.Equivs {
		_, _ = l.Ingest(proto.TrustPush{Equivocation: &it.Equivs[i]})
	}
	for i := range it.Issuers {
		_, _ = l.Ingest(proto.TrustPush{IssuerCompromise: &it.Issuers[i]})
	}
}

// TrustView summarises the ledger's trust state (for status and tests).
func (l *Ledger) TrustView() map[string]any {
	l.tmu.RLock()
	defer l.tmu.RUnlock()
	kids := []string{}
	for k := range l.distrusted {
		kids = append(kids, k)
	}
	q := []string{}
	for k := range l.quarantine {
		q = append(q, k)
	}
	sort.Strings(kids)
	sort.Strings(q)
	return map[string]any{"trust_seq": l.trustSeq, "revoked_authorizations": len(l.revokedH), "distrusted_kids": kids, "quarantined_peers": q}
}

func contains(xs []string, x string) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}

func shuffle(xs []string) {
	for i := len(xs) - 1; i > 0; i-- {
		n, _ := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		j := int(n.Int64())
		xs[i], xs[j] = xs[j], xs[i]
	}
}
