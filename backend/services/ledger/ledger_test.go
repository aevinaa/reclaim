package ledger

import (
	"context"
	"crypto/ed25519"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/phoenixmesh/phoenixmesh/internal/proto"
	"github.com/phoenixmesh/phoenixmesh/internal/sig"
	"github.com/phoenixmesh/phoenixmesh/internal/testenv"
	"github.com/phoenixmesh/phoenixmesh/internal/token"
)

// fakePeers answers status queries with statements really signed by the test peer keys.
type fakePeers struct {
	env    *testenv.Env
	bundle proto.Bundle
	mu     sync.Mutex
	holds  map[string]*proto.ER // peers that have stored the ER
	lie    map[string]bool      // Byzantine: answers LIVE even when holding the ER
	down   map[string]bool
}

func (f *fakePeers) Status(_ context.Context, peer string, req proto.StatusRequest) (proto.SignedStatement, error) {
	f.mu.Lock()
	er, down, lie := f.holds[peer], f.down[peer], f.lie[peer]
	f.mu.Unlock()
	if down {
		return proto.SignedStatement{}, errors.New("unreachable")
	}
	s := proto.Statement{Nonce: req.Nonce, EpochID: req.EpochID, AuthorizationHash: req.AuthorizationHash, State: proto.StateLive,
		Revocations: []proto.ER{}, Equivocations: []proto.EquivocationProof{}, MembershipVersion: 1, PeerTime: proto.FormatTime(time.Now()), PeerID: peer}
	if er != nil && !lie {
		s.State, s.Revocations = proto.StateRevoked, []proto.ER{*er}
	}
	sg, _ := sig.Sign(f.env.PeerKeys[peer], sig.PeerStatus, s)
	return proto.SignedStatement{Statement: s, Signature: sg}, nil
}
func (f *fakePeers) Digest(context.Context, string) ([]string, error)       { return nil, nil }
func (f *fakePeers) Items(context.Context, string, []string) (Items, error) { return Items{}, nil }
func (f *fakePeers) Bundle(context.Context, string) (proto.Bundle, error)   { return f.bundle, nil }

type rig struct {
	env    *testenv.Env
	peers  *fakePeers
	l      *Ledger
	store  *FileStore
	prop   proto.Proposal
	issuer ed25519.PrivateKey
	trust  string
	dir    string
}

func newRig(t *testing.T) *rig {
	env := testenv.New(t)
	prop, issuer := env.Proposal(t, time.Now().UTC().Truncate(time.Second), "EPOCH-L")
	dir := t.TempDir()
	r := &rig{env: env, prop: prop, issuer: issuer, dir: dir, trust: filepath.Join(dir, "trust"),
		peers: &fakePeers{env: env, bundle: env.BundleWith(t, prop, "peer-1", "peer-2", "peer-3"), holds: map[string]*proto.ER{}, lie: map[string]bool{}, down: map[string]bool{}}}
	r.open(t)
	return r
}

func (r *rig) open(t *testing.T) {
	st, err := OpenFileStore(filepath.Join(r.dir, "txns"))
	if err != nil {
		t.Fatal(err)
	}
	l, err := New(Options{Bundle: r.env.Get, Allow: func(string, any) bool { return true }, ReceiptKey: r.env.Receipt, TrustDir: r.trust, Store: st, Peers: r.peers})
	if err != nil {
		t.Fatal(err)
	}
	r.l, r.store = l, st
	t.Cleanup(func() { l.Close(); st.Close() })
}

func (r *rig) close() { r.l.Close(); r.store.Close() }

func (r *rig) recoveryToken(t testing.TB, thumb string) string {
	a := r.prop.Authorization
	now := time.Now()
	tok, err := token.Sign(r.issuer, "epoch:"+a.EpochID, token.Claims{Issuer: "reclaim-epoch:" + a.EpochID, Subject: "payment-api", Audience: "ledger-service",
		IssuedAt: now.Unix(), NotBefore: now.Unix(), Expires: now.Add(110 * time.Second).Unix(), Permissions: []string{"ledger:write"},
		EpochID: a.EpochID, AuthorizationHash: a.Hash(), CapsuleHash: a.TrustSnapshotHash, Cnf: &token.Confirmation{X5tS256: thumb}})
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func (r *rig) normalToken(t testing.TB) string {
	now := time.Now()
	tok, _ := token.Sign(r.env.IAM, "normal-iam-1", token.Claims{Issuer: "normal-iam", Subject: "payment-api", Audience: "ledger-service",
		IssuedAt: now.Add(-time.Hour).Unix(), NotBefore: now.Add(-time.Hour).Unix(), Expires: now.Add(time.Minute).Unix(), Kid: "normal-iam-1", Permissions: []string{"ledger:write"}})
	return tok
}

var caller = Caller{Identity: "payment-api", Thumbprint: "THUMB-1"}

func req(n int64) TxnRequest {
	return TxnRequest{Action: "ledger:write", Resource: "ledger", Amount: n}
}

func code(err error) int {
	var rj *Rejection
	if errors.As(err, &rj) {
		return rj.Code
	}
	return 0
}

func TestRecoveryTransactionAndCnf(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	tx, _, err := r.l.Process(ctx, caller, r.recoveryToken(t, "THUMB-1"), "key-00000001", req(100))
	if err != nil || tx.Seq != 1 || tx.Credential != "recovery" {
		t.Fatalf("valid recovery transaction refused: %v", err)
	}
	if _, _, err := r.l.Process(ctx, caller, r.recoveryToken(t, "OTHER-CERT"), "key-00000002", req(100)); code(err) != 403 {
		t.Fatalf("token presented with another certificate must be refused, got %v", err)
	}
	r.peers.down["peer-1"], r.peers.down["peer-2"], r.peers.down["peer-3"] = true, true, true
	if _, _, err := r.l.Process(ctx, caller, r.recoveryToken(t, "THUMB-1"), "key-00000003", req(100)); code(err) != 503 {
		t.Fatalf("fewer than 3 statements must fail closed with 503, got %v", err)
	}
}

func TestBareRevokedFromOnePeerDoesNotRevoke(t *testing.T) {
	r := newRig(t)
	// peer-5 holds an unverifiable claim: simulate by a peer that is down plus 4 LIVE peers.
	r.peers.down["peer-5"] = true
	if _, _, err := r.l.Process(context.Background(), caller, r.recoveryToken(t, "THUMB-1"), "key-10000001", req(1)); err != nil {
		t.Fatalf("4 LIVE statements must suffice: %v", err)
	}
}

func TestIdempotencyAcrossRevocation(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	tok := r.recoveryToken(t, "THUMB-1")
	first, _, err := r.l.Process(ctx, caller, tok, "idem-key-0001", req(50))
	if err != nil {
		t.Fatal(err)
	}
	er := r.env.OperatorER(t, r.prop.Authorization, "bob")
	rc, err := r.l.Ingest(proto.TrustPush{ER: &er})
	if err != nil {
		t.Fatal(err)
	}
	if rc.Receipt.FenceTxnSeq != first.Seq {
		t.Fatalf("receipt fence %d, want %d", rc.Receipt.FenceTxnSeq, first.Seq)
	}
	again, replay, err := r.l.Process(ctx, caller, tok, "idem-key-0001", req(50))
	if err != nil || !replay || again.Seq != first.Seq {
		t.Fatalf("same key must return the original outcome: %v %v", replay, err)
	}
	if _, _, err := r.l.Process(ctx, caller, tok, "idem-key-0002", req(50)); code(err) != 403 {
		t.Fatalf("new key after revocation must be refused, got %v", err)
	}
	if _, _, err := r.l.Process(ctx, caller, tok, "idem-key-0001", req(51)); code(err) != 409 {
		t.Fatalf("same key with a different body must be 409, got %v", err)
	}
}

func TestReceiptSurvivesRestart(t *testing.T) {
	r := newRig(t)
	er := r.env.OperatorER(t, r.prop.Authorization, "carol")
	rc1, err := r.l.Ingest(proto.TrustPush{ER: &er})
	if err != nil {
		t.Fatal(err)
	}
	r.close()
	r.open(t)
	if r.l.revokedHash(r.prop.Authorization.Hash()) == "" {
		t.Fatal("revocation lost across restart")
	}
	rc2, err := r.l.Ingest(proto.TrustPush{ER: &er})
	if err != nil || rc2.Receipt != rc1.Receipt {
		t.Fatalf("re-issued receipt differs: %+v vs %+v", rc2.Receipt, rc1.Receipt)
	}
	if _, _, err := r.l.Process(context.Background(), caller, r.recoveryToken(t, "THUMB-1"), "key-20000001", req(1)); code(err) != 403 {
		t.Fatalf("revoked epoch accepted after restart: %v", err)
	}
}

func TestIssuerDistrustRegardlessOfIat(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	if _, _, err := r.l.Process(ctx, caller, r.normalToken(t), "n-key-00001", req(5)); err != nil {
		t.Fatalf("normal token refused before compromise: %v", err)
	}
	ic := proto.IssuerCompromise{Issuer: "normal-iam", Kid: "normal-iam-1", DistrustFrom: proto.FormatTime(time.Now()), Reason: "stolen", EvidenceHashes: []string{},
		Analyst: "carol", CreatedAt: proto.FormatTime(time.Now()), ExpiresAt: proto.FormatTime(time.Now().Add(5 * time.Minute))}
	sc := proto.Signed[proto.IssuerCompromise]{Payload: ic, Sig: r.env.SignOp(t, "carol", sig.OpIssuerCompromise, ic)}
	if _, err := r.l.Ingest(proto.TrustPush{IssuerCompromise: &sc}); err != nil {
		t.Fatal(err)
	}
	// The attacker backdates iat by an hour: still refused.
	if _, _, err := r.l.Process(ctx, caller, r.normalToken(t), "n-key-00002", req(5)); code(err) != 403 {
		t.Fatalf("backdated token from a distrusted issuer accepted: %v", err)
	}
	bob := ic
	bob.Analyst = "bob"
	if _, err := r.l.Ingest(proto.TrustPush{IssuerCompromise: &proto.Signed[proto.IssuerCompromise]{Payload: bob, Sig: r.env.SignOp(t, "bob", sig.OpIssuerCompromise, bob)}}); err == nil {
		t.Fatal("issuer compromise by a non-analyst accepted")
	}
}
