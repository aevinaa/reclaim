package coordinator

import (
	"context"
	"net/http"
	"os"
	"path/filepath"

	"github.com/phoenixmesh/phoenixmesh/internal/audit"
	"github.com/phoenixmesh/phoenixmesh/internal/httpx"
	"github.com/phoenixmesh/phoenixmesh/internal/proto"
	"github.com/phoenixmesh/phoenixmesh/internal/sig"
	"github.com/phoenixmesh/phoenixmesh/internal/svc"
)

type mtlsPeers struct {
	c   *http.Client
	env *svc.Env
}

func (m *mtlsPeers) url(id, path string) (string, error) {
	a, err := m.env.Addr(id)
	return a + path, err
}

func (m *mtlsPeers) post(ctx context.Context, id, path string, in, out any) error {
	u, err := m.url(id, path)
	if err != nil {
		return err
	}
	return httpx.Do(ctx, m.c, http.MethodPost, u, in, out, nil)
}

func (m *mtlsPeers) Propose(ctx context.Context, peer string, p proto.Proposal) (proto.SignedVote, error) {
	var v proto.SignedVote
	return v, m.post(ctx, peer, "/v2/proposal", p, &v)
}
func (m *mtlsPeers) Witness(ctx context.Context, peer, h string) (proto.SignedWitness, error) {
	var w proto.SignedWitness
	return w, m.post(ctx, peer, "/v2/witness", map[string]string{"capsule_hash": h}, &w)
}
func (m *mtlsPeers) Challenge(ctx context.Context, peer, nonce string) (proto.SignedChallengeResponse, error) {
	var r proto.SignedChallengeResponse
	return r, m.post(ctx, peer, "/v2/challenge", proto.Challenge{Nonce: nonce}, &r)
}
func (m *mtlsPeers) Checkpoint(ctx context.Context, peer string, cp proto.Checkpoint) (proto.SignedCheckpointSig, error) {
	var s proto.SignedCheckpointSig
	return s, m.post(ctx, peer, "/v2/checkpoint", cp, &s)
}
func (m *mtlsPeers) Anchors(ctx context.Context, peer string) ([]audit.AnchoredCheckpoint, error) {
	u, err := m.url(peer, "/v2/checkpoints")
	if err != nil {
		return nil, err
	}
	var a []audit.AnchoredCheckpoint
	return a, httpx.Do(ctx, m.c, http.MethodGet, u, nil, &a, nil)
}
func (m *mtlsPeers) PushPeer(ctx context.Context, peer string, tp proto.TrustPush) (proto.SignedAck, error) {
	var a proto.SignedAck
	if tp.IssuerCompromise != nil {
		return a, m.post(ctx, peer, "/v2/trust/issuer-compromise", tp.IssuerCompromise, nil)
	}
	return a, m.post(ctx, peer, "/v2/revocations", tp, &a)
}
func (m *mtlsPeers) PushLedger(ctx context.Context, tp proto.TrustPush) (proto.SignedReceipt, error) {
	var r proto.SignedReceipt
	return r, m.post(ctx, "ledger-service", "/v2/revocations", tp, &r)
}
func (m *mtlsPeers) Lab(ctx context.Context, peer, flag string) error {
	return m.post(ctx, peer, "/v2/lab/"+flag, map[string]string{}, nil)
}

// Run starts the coordinator.
func Run(ctx context.Context) error {
	base, err := svc.Start(ctx, true)
	if err != nil {
		return err
	}
	key, err := sig.ReadPrivate(filepath.Join(base.Env.Secrets, "audit.key"))
	if err != nil {
		return err
	}
	if pub, err := sig.DecodePublic(base.EA.Get().Trust.AuditPublicKey); err != nil || !pub.Equal(key.Public()) {
		return errMismatch("audit key does not match the trust config")
	}
	peers := &mtlsPeers{c: base.Client, env: base.Env}
	var labHook func(ctx context.Context, target, action string) error
	if base.Env.Lab {
		labHook = func(ctx context.Context, target, action string) error {
			return peers.post(ctx, target, "/v2/lab/"+action, map[string]string{}, nil)
		}
	}
	c, err := New(Options{Bundle: base.EA.Get, Allow: func(pkg string, in any) bool { return base.Policy.Allow(ctx, pkg, in) },
		AuditKey: key, StateDir: filepath.Join(base.Env.State, "wal"), Peers: peers, Lab: base.Env.Lab, LabService: labHook,
		Analyst: NewAnalyst(os.Getenv("OLLAMA_URL"), envOr("OLLAMA_MODEL", "llama3.2:1b"))})
	if err != nil {
		return err
	}
	defer c.Close()
	go c.Loops(ctx)
	return httpx.Serve(ctx, base.Env.Listen, base.TLS, c.Router())
}

type errMismatch string

func (e errMismatch) Error() string { return string(e) }

func envOr(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}
