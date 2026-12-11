package coordinator

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/phoenixmesh/phoenixmesh/internal/audit"
	"github.com/phoenixmesh/phoenixmesh/internal/lifecycle"
	"github.com/phoenixmesh/phoenixmesh/internal/proto"
	"github.com/phoenixmesh/phoenixmesh/internal/sig"
	"github.com/phoenixmesh/phoenixmesh/internal/testenv"
	"github.com/phoenixmesh/phoenixmesh/internal/token"
	"github.com/phoenixmesh/phoenixmesh/services/ledger"
	"github.com/phoenixmesh/phoenixmesh/services/peer"
)

// In-process integration: real coordinator, 5 real peers (own WAL state), real ledger.
// Transport is in-memory; OPA is replaced by allow-all (policies are tested separately).

type bus struct {
	mu    sync.Mutex
	peers map[string]*peer.Peer
}
type port struct {
	b  *bus
	id string
}

func (p *port) Publish(d []byte) error {
	p.b.mu.Lock()
	defer p.b.mu.Unlock()
	for id, x := range p.b.peers {
		if id != p.id {
			go x.Deliver(append([]byte(nil), d...))
		}
	}
	return nil
}
func (p *port) SetMuted(bool) {}

type client struct {
	peers map[string]*peer.Peer
	l     *ledger.Ledger
	c     *Coordinator
}

func (f *client) p(id string) (*peer.Peer, error) {
	x, ok := f.peers[id]
	if !ok {
		return nil, errors.New("no peer")
	}
	return x, nil
}
func (f *client) Propose(ctx context.Context, id string, pr proto.Proposal) (proto.SignedVote, error) {
	x, err := f.p(id)
	if err != nil {
		return proto.SignedVote{}, err
	}
	return x.Propose(ctx, pr)
}
func (f *client) Witness(_ context.Context, id, h string) (proto.SignedWitness, error) {
	x, err := f.p(id)
	if err != nil {
		return proto.SignedWitness{}, err
	}
	return x.Witness(h)
}
func (f *client) Challenge(_ context.Context, id, n string) (proto.SignedChallengeResponse, error) {
	x, err := f.p(id)
	if err != nil {
		return proto.SignedChallengeResponse{}, err
	}
	return x.Challenge(n)
}
func (f *client) Checkpoint(ctx context.Context, id string, cp proto.Checkpoint) (proto.SignedCheckpointSig, error) {
	x, err := f.p(id)
	if err != nil {
		return proto.SignedCheckpointSig{}, err
	}
	return x.Countersign(ctx, cp)
}
func (f *client) Anchors(_ context.Context, id string) ([]audit.AnchoredCheckpoint, error) {
	x, err := f.p(id)
	if err != nil {
		return nil, err
	}
	b, _ := json.Marshal(x.Anchors())
	var out []audit.AnchoredCheckpoint
	return out, json.Unmarshal(b, &out)
}
func (f *client) PushPeer(_ context.Context, id string, tp proto.TrustPush) (proto.SignedAck, error) {
	x, err := f.p(id)
	if err != nil {
		return proto.SignedAck{}, err
	}
	a, err := x.PushRevocation(tp)
	if err != nil {
		return proto.SignedAck{}, err
	}
	ack, _ := a.(proto.SignedAck)
	return ack, nil
}
func (f *client) PushLedger(_ context.Context, tp proto.TrustPush) (proto.SignedReceipt, error) {
	return f.l.Ingest(tp)
}
func (f *client) Lab(_ context.Context, id, flag string) error {
	x, err := f.p(id)
	if err != nil {
		return err
	}
	return x.Lab(flag)
}

// ledger-side peer API
func (f *client) Status(_ context.Context, id string, r proto.StatusRequest) (proto.SignedStatement, error) {
	x, err := f.p(id)
	if err != nil {
		return proto.SignedStatement{}, err
	}
	return x.Status(r)
}
func (f *client) Digest(context.Context, string) ([]string, error) { return nil, nil }
func (f *client) Items(context.Context, string, []string) (ledger.Items, error) {
	return ledger.Items{}, nil
}
func (f *client) Bundle(_ context.Context, epoch string) (proto.Bundle, error) {
	return f.c.Bundle(epoch)
}

func sign(t *testing.T, env *testenv.Env, op string, p Prepared) string {
	s, err := proto.SignOperator(env.OpKeys[op], op, sig.Domain(p.Request.Domain), json.RawMessage(p.Request.Payload))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := proto.SignatureBlock(s)
	return b
}

func wait(t *testing.T, what string, f func() bool) {
	t.Helper()
	for i := 0; i < 200; i++ {
		if f() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timeout: %s", what)
}

func TestEndToEndInProcess(t *testing.T) {
	env := testenv.New(t)
	root := t.TempDir()
	allow := func(string, any) bool { return true }
	b := &bus{peers: map[string]*peer.Peer{}}
	fc := &client{peers: map[string]*peer.Peer{}}
	for i := 1; i <= 5; i++ {
		id := fmt.Sprintf("peer-%d", i)
		p, err := peer.New(peer.Options{ID: id, Key: env.PeerKeys[id], Bundle: env.Get, Allow: allow, StateDir: filepath.Join(root, id),
			Transport: &port{b: b, id: id}, Settle: 100 * time.Millisecond, Lab: true,
			PushLedger: func(_ context.Context, tp proto.TrustPush) (proto.SignedReceipt, error) { return fc.l.Ingest(tp) },
			FetchSegment: func(_ context.Context, from, to int64) ([]json.RawMessage, error) {
				seg, err := fc.c.Segment(from, to)
				var out []json.RawMessage
				for _, e := range seg {
					r, _ := json.Marshal(e)
					out = append(out, r)
				}
				return out, err
			},
			VerifySegment: func(head string, seq int64, raw []json.RawMessage) (string, int64, error) {
				var evs []audit.Event
				for _, r := range raw {
					var e audit.Event
					_ = json.Unmarshal(r, &e)
					evs = append(evs, e)
				}
				return audit.VerifySegment(head, seq, evs, env.Audit.Public().(ed25519.PublicKey))
			}})
		if err != nil {
			t.Fatal(err)
		}
		defer p.Close()
		b.peers[id], fc.peers[id] = p, p
	}
	st, _ := ledger.OpenFileStore(filepath.Join(root, "ledger-txn"))
	defer st.Close()
	l, err := ledger.New(ledger.Options{Bundle: env.Get, Allow: allow, ReceiptKey: env.Receipt, TrustDir: filepath.Join(root, "ledger-trust"), Store: st, Peers: fc})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	fc.l = l
	c, err := New(Options{Bundle: env.Get, Allow: allow, AuditKey: env.Audit, StateDir: filepath.Join(root, "coord"), Peers: fc, Lab: true})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	fc.c = c
	ctx := context.Background()
	c.challengeAll(ctx)
	c.ensureWitnessed(ctx, env.Capsule.CapsuleHash)

	// Declare (alice).
	pd, err := c.Prepare("alice", ActDeclare, PrepareParams{Summary: "IAM signing key stolen", RequestsRecovery: true})
	if err != nil {
		t.Fatal(err)
	}
	out, err := c.Submit(ctx, "alice", ActDeclare, pd.Request.PayloadHash, sign(t, env, "alice", pd))
	if err != nil {
		t.Fatal(err)
	}
	inc := out.(*Incident).ID
	// R1: alice cannot approve her own declaration.
	if pa, err := c.Prepare("alice", ActApprove, PrepareParams{IncidentID: inc}); err == nil {
		if _, err := c.Submit(ctx, "alice", ActApprove, pa.Request.PayloadHash, sign(t, env, "alice", pa)); err == nil {
			t.Fatal("self-approval accepted")
		}
	}
	// A signature by bob submitted in alice's session is refused.
	pa, err := c.Prepare("bob", ActApprove, PrepareParams{IncidentID: inc})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Submit(ctx, "alice", ActApprove, pa.Request.PayloadHash, sign(t, env, "bob", pa)); err == nil {
		t.Fatal("signature submitted by another operator's session accepted")
	}
	if _, err := c.Submit(ctx, "bob", ActApprove, pa.Request.PayloadHash, sign(t, env, "bob", pa)); err != nil {
		t.Fatal(err)
	}
	wait(t, "epoch ACTIVE after 3 peer votes", func() bool {
		v, _ := c.Incident(inc)
		return v.Status == lifecycle.Active
	})
	v, _ := c.Incident(inc)
	epoch := v.EpochID
	// Credential issuance: tampered evidence refused, correct evidence issued.
	var bad CredentialRequest
	bad.Permissions = []string{"ledger:write"}
	bad.Evidence.ImageDigest, bad.Evidence.ConfigHash = "sha256:tampered", env.Capsule.ConfigHash
	if _, err := c.Credentials("payment-api", &pkiCert{Thumbprint: "T"}, bad); err == nil {
		t.Fatal("tampered evidence accepted")
	}
	good := bad
	good.Evidence.ImageDigest = env.Capsule.ImageDigest
	cr, err := c.Credentials("payment-api", &pkiCert{Thumbprint: "T"}, good)
	if err != nil {
		t.Fatal(err)
	}
	_, cl, _ := token.Parse(cr.Token)
	if cl.Cnf == nil || cl.Cnf.X5tS256 != "T" || cl.Expires-cl.IssuedAt > 120 {
		t.Fatalf("token not certificate-bound or TTL too long: %+v", cl)
	}
	tx, _, err := l.Process(ctx, ledger.Caller{Identity: "payment-api", Thumbprint: "T"}, cr.Token, "e2e-key-0001", ledger.TxnRequest{Action: "ledger:write", Resource: "ledger", Amount: 4200})
	if err != nil {
		t.Fatalf("ledger refused the recovery transaction: %v", err)
	}
	// Revoke (alice).
	pr, err := c.Prepare("alice", ActRevoke, PrepareParams{EpochID: epoch, Reason: "test complete"})
	if err != nil {
		t.Fatal(err)
	}
	rt, err := c.Submit(ctx, "alice", ActRevoke, pr.Request.PayloadHash, sign(t, env, "alice", pr))
	if err != nil {
		t.Fatal(err)
	}
	c.retryPushes(ctx)
	h := rt.(*RevTrack).Hash
	rs, _ := c.Revocation(h)
	if !strings.Contains(strings.Join(rs.Status, ","), RevAtLedger) || rs.Receipt == nil || rs.Receipt.FenceTxnSeq != tx.Seq {
		t.Fatalf("revocation status %+v", rs)
	}
	if _, _, err := l.Process(ctx, ledger.Caller{Identity: "payment-api", Thumbprint: "T"}, cr.Token, "e2e-key-0002", ledger.TxnRequest{Action: "ledger:write", Resource: "ledger", Amount: 1}); err == nil {
		t.Fatal("transaction after revocation accepted")
	}
	v, _ = c.Incident(inc)
	if v.Status != lifecycle.Revoked {
		t.Fatalf("incident status %s", v.Status)
	}
	// Audit: checkpoint countersigned by peers, then VALID.
	c.checkpoint(ctx)
	wait(t, "peers exchange checkpoint signatures", func() bool { return len(c.VerifyAudit(ctx).AnchoredBy) >= 3 })
	c.checkpoint(ctx)
	if r := c.VerifyAudit(ctx); r.Status == audit.Invalid {
		t.Fatalf("audit %+v", r)
	}
}

func TestAssertionRolesIgnored(t *testing.T) {
	env := testenv.New(t)
	c, err := New(Options{Bundle: env.Get, Allow: func(string, any) bool { return true }, AuditKey: env.Audit, StateDir: t.TempDir(), Peers: &client{}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	mk := func(op, nonce string, extra map[string]any) *httptestReq {
		now := time.Now()
		a := proto.Assertion{OperatorID: op, SessionID: "s", AuthTime: proto.FormatTime(now), RequestMethod: "GET", RequestPath: "/v2/state",
			RequestBodyHash: proto.BodyHash(nil), IssuedAt: proto.FormatTime(now), ExpiresAt: proto.FormatTime(now.Add(20 * time.Second)), Nonce: nonce}
		s, _ := sig.Sign(env.Assertion, sig.GatewayAssertion, a)
		raw, _ := json.Marshal(map[string]any{"assertion": a, "signature": s})
		var m map[string]any
		_ = json.Unmarshal(raw, &m)
		for k, v := range extra {
			m[k] = v
		}
		raw, _ = json.Marshal(m)
		return newReq(raw)
	}
	r := mk("dave", "nonce-000000000001", map[string]any{"roles": []string{"SystemAdministrator", "RecoveryApprover"}})
	op, err := c.VerifyAssertion(r.r, nil)
	if err != nil || op != "dave" {
		t.Fatalf("assertion: %v", err)
	}
	c.mu.Lock()
	err = c.operatorAllowedLocked("dave", []string{"recovery:approve"}, "")
	anomaly := c.st.Events[len(c.st.Events)-1].Type
	c.mu.Unlock()
	if anomaly != "GATEWAY_ASSERTION_ANOMALY" {
		t.Fatalf("injected roles not logged, last event %s", anomaly)
	}
	_ = err // allow-all policy in this test; roles are evaluated from the directory (see policy tests)
	if _, err := c.VerifyAssertion(mk("dave", "nonce-000000000001", nil).r, nil); err == nil {
		t.Fatal("replayed assertion nonce accepted")
	}
}
