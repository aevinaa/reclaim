package peer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/phoenixmesh/phoenixmesh/internal/audit"
	"github.com/phoenixmesh/phoenixmesh/internal/httpx"
	"github.com/phoenixmesh/phoenixmesh/internal/mesh"
	"github.com/phoenixmesh/phoenixmesh/internal/proto"
	"github.com/phoenixmesh/phoenixmesh/internal/sig"
	"github.com/phoenixmesh/phoenixmesh/internal/svc"
)

// Run starts a peer: mTLS API, libp2p mesh and background loops.
func Run(ctx context.Context) error {
	base, err := svc.Start(ctx, true)
	if err != nil {
		return err
	}
	env := base.Env
	key, err := sig.ReadPrivate(filepath.Join(env.Secrets, "identity.key"))
	if err != nil {
		return err
	}
	self, ok := base.EA.Get().Manifest.Peer(env.Identity)
	if !ok {
		return fmt.Errorf("%s is not in the membership manifest", env.Identity)
	}
	if pub, err := sig.DecodePublic(self.PublicKey); err != nil || !pub.Equal(key.Public()) {
		return errors.New("identity key does not match the membership manifest entry")
	}
	ledgerURL, err := env.Addr("ledger-service")
	if err != nil {
		return err
	}
	coordURL, err := env.Addr("coordinator")
	if err != nil {
		return err
	}
	var p *Peer
	tr := &lateTransport{}
	p, err = New(Options{
		ID: env.Identity, Key: key, Bundle: base.EA.Get, StateDir: filepath.Join(env.State, "wal"), Transport: tr, Lab: env.Lab,
		Allow: func(pkg string, in any) bool { return base.Policy.Allow(ctx, pkg, in) },
		PushLedger: func(c context.Context, tp proto.TrustPush) (proto.SignedReceipt, error) {
			var rc proto.SignedReceipt
			err := httpx.Do(c, base.Client, http.MethodPost, ledgerURL+"/v2/revocations", tp, &rc, nil)
			return rc, err
		},
		Heartbeat: func(c context.Context, hb Heartbeat) error {
			return httpx.Do(c, base.Client, http.MethodPost, coordURL+"/v2/peer/heartbeat", hb, nil, nil)
		},
		FetchSegment: func(c context.Context, from, to int64) ([]json.RawMessage, error) {
			var seg []json.RawMessage
			err := httpx.Do(c, base.Client, http.MethodGet, fmt.Sprintf("%s/v2/audit/segment?from=%d&to=%d", coordURL, from, to), nil, &seg, nil)
			return seg, err
		},
		VerifySegment: func(prevHead string, prevSeq int64, raw []json.RawMessage) (string, int64, error) {
			pub, err := sig.DecodePublic(base.EA.Get().Trust.AuditPublicKey)
			if err != nil {
				return "", 0, err
			}
			evs := make([]audit.Event, 0, len(raw))
			for _, r := range raw {
				var e audit.Event
				if err := json.Unmarshal(r, &e); err != nil {
					return "", 0, err
				}
				evs = append(evs, e)
			}
			return audit.VerifySegment(prevHead, prevSeq, evs, pub)
		},
	})
	if err != nil {
		return err
	}
	defer p.Close()

	boot := map[string]string{}
	for _, kv := range strings.Split(os.Getenv("MESH_BOOTSTRAP"), ",") {
		if k, v, ok := strings.Cut(strings.TrimSpace(kv), "="); ok {
			boot[k] = v
		}
	}
	listen := os.Getenv("MESH_LISTEN")
	if listen == "" {
		listen = "/ip4/0.0.0.0/tcp/4001"
	}
	m, err := mesh.Start(ctx, mesh.Config{PeerID: env.Identity, Key: key, Bundle: base.EA.Get, ListenAddr: listen, Bootstrap: boot,
		AdvertiseNone: os.Getenv("MESH_ADVERTISE_NONE") == "true", Deliver: p.Deliver})
	if err != nil {
		return fmt.Errorf("mesh: %w", err)
	}
	defer m.Close()
	tr.set(m)
	go p.Loops(ctx)
	return httpx.Serve(ctx, env.Listen, base.TLS, p.Router())
}

// lateTransport lets the peer be constructed before the mesh exists.
type lateTransport struct{ m *mesh.Mesh }

func (l *lateTransport) set(m *mesh.Mesh) { l.m = m }
func (l *lateTransport) Publish(d []byte) error {
	if l.m == nil {
		return errors.New("mesh not started")
	}
	return l.m.Publish(d)
}
func (l *lateTransport) SetMuted(v bool) {
	if l.m != nil {
		l.m.SetMuted(v)
	}
}

func decodeOr400[T any](w http.ResponseWriter, r *http.Request) (T, bool) {
	var v T
	if err := httpx.Decode(r, &v); err != nil {
		httpx.Error(w, http.StatusBadRequest, err)
		return v, false
	}
	return v, true
}

// Router exposes the peer's mTLS API (§16.3).
func (p *Peer) Router() http.Handler {
	r := httpx.NewRouter()
	coord := []string{"coordinator"}
	r.Handle("POST /v2/proposal", coord, func(w http.ResponseWriter, req *http.Request) {
		pr, ok := decodeOr400[proto.Proposal](w, req)
		if !ok {
			return
		}
		v, err := p.Propose(req.Context(), pr)
		if err != nil {
			code := http.StatusServiceUnavailable
			if errors.Is(err, ErRefused) {
				code = http.StatusConflict
			}
			httpx.Error(w, code, err)
			return
		}
		httpx.JSON(w, http.StatusOK, v)
	})
	r.Handle("POST /v2/witness", coord, func(w http.ResponseWriter, req *http.Request) {
		in, ok := decodeOr400[struct {
			CapsuleHash string `json:"capsule_hash"`
		}](w, req)
		if !ok {
			return
		}
		sw, err := p.Witness(in.CapsuleHash)
		if err != nil {
			httpx.Error(w, http.StatusConflict, err)
			return
		}
		httpx.JSON(w, http.StatusOK, sw)
	})
	r.Handle("POST /v2/challenge", coord, func(w http.ResponseWriter, req *http.Request) {
		in, ok := decodeOr400[proto.Challenge](w, req)
		if !ok {
			return
		}
		resp, err := p.Challenge(in.Nonce)
		if err != nil {
			httpx.Error(w, http.StatusServiceUnavailable, err)
			return
		}
		httpx.JSON(w, http.StatusOK, resp)
	})
	r.Handle("POST /v2/checkpoint", coord, func(w http.ResponseWriter, req *http.Request) {
		cp, ok := decodeOr400[proto.Checkpoint](w, req)
		if !ok {
			return
		}
		s, err := p.Countersign(req.Context(), cp)
		if err != nil {
			httpx.Error(w, http.StatusConflict, err)
			return
		}
		httpx.JSON(w, http.StatusOK, s)
	})
	r.Handle("GET /v2/checkpoints", []string{"coordinator", "audit-verifier", "ledger-service"}, func(w http.ResponseWriter, req *http.Request) {
		if p.Offline() {
			httpx.Error(w, http.StatusServiceUnavailable, errors.New("peer unavailable"))
			return
		}
		httpx.JSON(w, http.StatusOK, p.Anchors())
	})
	r.Handle("POST /v2/revocations", coord, func(w http.ResponseWriter, req *http.Request) {
		tp, ok := decodeOr400[proto.TrustPush](w, req)
		if !ok {
			return
		}
		ack, err := p.PushRevocation(tp)
		if err != nil {
			httpx.Error(w, http.StatusConflict, err)
			return
		}
		httpx.JSON(w, http.StatusOK, ack)
	})
	r.Handle("POST /v2/trust/issuer-compromise", coord, func(w http.ResponseWriter, req *http.Request) {
		c, ok := decodeOr400[proto.Signed[proto.IssuerCompromise]](w, req)
		if !ok {
			return
		}
		if _, err := p.PushRevocation(proto.TrustPush{IssuerCompromise: &c}); err != nil {
			httpx.Error(w, http.StatusConflict, err)
			return
		}
		httpx.JSON(w, http.StatusOK, map[string]string{"status": "stored"})
	})
	ledger := []string{"ledger-service"}
	r.Handle("POST /v2/status", ledger, func(w http.ResponseWriter, req *http.Request) {
		in, ok := decodeOr400[proto.StatusRequest](w, req)
		if !ok {
			return
		}
		s, err := p.Status(in)
		if err != nil {
			httpx.Error(w, http.StatusServiceUnavailable, err)
			return
		}
		httpx.JSON(w, http.StatusOK, s)
	})
	r.Handle("GET /v2/revocations/digest", ledger, func(w http.ResponseWriter, req *http.Request) {
		if p.Offline() {
			httpx.Error(w, http.StatusServiceUnavailable, errors.New("peer unavailable"))
			return
		}
		d, hs := p.DigestAndHashes()
		httpx.JSON(w, http.StatusOK, map[string]any{"digest": d, "hashes": hs})
	})
	r.Handle("POST /v2/revocations/items", ledger, func(w http.ResponseWriter, req *http.Request) {
		in, ok := decodeOr400[struct {
			Hashes []string `json:"hashes"`
		}](w, req)
		if !ok {
			return
		}
		httpx.JSON(w, http.StatusOK, p.Items(in.Hashes))
	})
	r.Handle("POST /v2/lab/{flag}", coord, func(w http.ResponseWriter, req *http.Request) {
		if !p.o.Lab {
			http.NotFound(w, req)
			return
		}
		if err := p.Lab(req.PathValue("flag")); err != nil {
			httpx.Error(w, http.StatusBadRequest, err)
			return
		}
		httpx.JSON(w, http.StatusOK, map[string]any{"flag": req.PathValue("flag"), "simulated": true})
	})
	r.Handle("GET /metrics", []string{"monitor"}, func(w http.ResponseWriter, req *http.Request) { p.Metrics(w) })
	r.Handle("GET /healthz", []string{"*"}, func(w http.ResponseWriter, req *http.Request) {
		httpx.JSON(w, http.StatusOK, map[string]any{"status": "ok", "peer": p.o.ID, "lab_offline": p.Offline(), "pid": strconv.Itoa(os.Getpid())})
	})
	return r
}
