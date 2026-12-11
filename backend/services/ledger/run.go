package ledger

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib" // registers the "pgx" database/sql driver

	"github.com/phoenixmesh/phoenixmesh/internal/httpx"
	"github.com/phoenixmesh/phoenixmesh/internal/pki"
	"github.com/phoenixmesh/phoenixmesh/internal/proto"
	"github.com/phoenixmesh/phoenixmesh/internal/sig"
	"github.com/phoenixmesh/phoenixmesh/internal/svc"
)

type mtlsPeers struct {
	c   *http.Client
	env *svc.Env
}

func (m *mtlsPeers) Status(ctx context.Context, peer string, req proto.StatusRequest) (proto.SignedStatement, error) {
	var s proto.SignedStatement
	u, err := m.env.Addr(peer)
	if err != nil {
		return s, err
	}
	return s, httpx.Do(ctx, m.c, http.MethodPost, u+"/v2/status", req, &s, nil)
}

func (m *mtlsPeers) Digest(ctx context.Context, peer string) ([]string, error) {
	u, err := m.env.Addr(peer)
	if err != nil {
		return nil, err
	}
	var d struct {
		Hashes []string `json:"hashes"`
	}
	return d.Hashes, httpx.Do(ctx, m.c, http.MethodGet, u+"/v2/revocations/digest", nil, &d, nil)
}

func (m *mtlsPeers) Items(ctx context.Context, peer string, hashes []string) (Items, error) {
	u, err := m.env.Addr(peer)
	if err != nil {
		return Items{}, err
	}
	var it Items
	return it, httpx.Do(ctx, m.c, http.MethodPost, u+"/v2/revocations/items", map[string]any{"hashes": hashes}, &it, nil)
}

func (m *mtlsPeers) Bundle(ctx context.Context, epoch string) (proto.Bundle, error) {
	u, err := m.env.Addr("coordinator")
	if err != nil {
		return proto.Bundle{}, err
	}
	var b proto.Bundle
	return b, httpx.Do(ctx, m.c, http.MethodGet, u+"/v2/epochs/"+epoch+"/bundle", nil, &b, nil)
}

// Run starts the ledger. The trust store is loaded before the listener opens.
func Run(ctx context.Context) error {
	base, err := svc.Start(ctx, true)
	if err != nil {
		return err
	}
	key, err := sig.ReadPrivate(filepath.Join(base.Env.Secrets, "receipt.key"))
	if err != nil {
		return err
	}
	if pub, err := sig.DecodePublic(base.EA.Get().Trust.LedgerReceiptKey); err != nil || !pub.Equal(key.Public()) {
		return errors.New("receipt key does not match the trust config")
	}
	var store Store
	if url := os.Getenv("LEDGER_DATABASE_URL"); url != "" {
		store, err = OpenPGStore(ctx, url)
	} else {
		store, err = OpenFileStore(filepath.Join(base.Env.State, "transactions"))
	}
	if err != nil {
		return err
	}
	defer store.Close()
	l, err := New(Options{Bundle: base.EA.Get, Allow: func(pkg string, in any) bool { return base.Policy.Allow(ctx, pkg, in) },
		ReceiptKey: key, TrustDir: filepath.Join(base.Env.State, "trust"), Store: store,
		Peers: &mtlsPeers{c: httpx.Client(base.TLS, 3*time.Second), env: base.Env}})
	if err != nil {
		return err
	}
	defer l.Close()
	go func() {
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				l.Pull(ctx)
			}
		}
	}()
	return httpx.Serve(ctx, base.Env.Listen, base.TLS, l.Router())
}

// Router exposes the ledger's mTLS API (§16.4).
func (l *Ledger) Router() http.Handler {
	r := httpx.NewRouter()
	workloads := []string{"payment-api", "reporting-api"}
	r.Handle("POST /v2/transactions", workloads, func(w http.ResponseWriter, req *http.Request) {
		var in TxnRequest
		if err := httpx.Decode(req, &in); err != nil {
			httpx.Error(w, http.StatusBadRequest, err)
			return
		}
		_, cert, _ := pki.PeerIdentity(req.TLS)
		bearer := strings.TrimPrefix(req.Header.Get("Authorization"), "Bearer ")
		t, replay, err := l.Process(req.Context(), Caller{Identity: httpx.Caller(req), Thumbprint: pki.Thumbprint(cert)}, bearer, req.Header.Get("Idempotency-Key"), in)
		if err != nil {
			var rj *Rejection
			if errors.As(err, &rj) {
				httpx.Error(w, rj.Code, rj)
				return
			}
			httpx.Error(w, http.StatusInternalServerError, err)
			return
		}
		code := http.StatusCreated
		if replay {
			code = http.StatusOK
			w.Header().Set("Idempotent-Replay", "true")
		}
		httpx.JSON(w, code, t)
	})
	r.Handle("GET /v2/transactions", workloads, func(w http.ResponseWriter, req *http.Request) {
		if !l.canRead(httpx.Caller(req)) {
			httpx.Error(w, http.StatusForbidden, errors.New("ledger:read required"))
			return
		}
		lim, _ := strconv.Atoi(req.URL.Query().Get("limit"))
		ts, err := l.o.Store.List(req.Context(), lim)
		if err != nil {
			httpx.Error(w, http.StatusInternalServerError, err)
			return
		}
		if ts == nil {
			ts = []Txn{}
		}
		httpx.JSON(w, http.StatusOK, map[string]any{"transactions": ts, "trust": l.TrustView()})
	})
	r.Handle("GET /v2/transactions/by-key/{key}", workloads, func(w http.ResponseWriter, req *http.Request) {
		t, err := l.o.Store.ByKey(req.Context(), httpx.Caller(req), req.PathValue("key"))
		if err != nil {
			httpx.Error(w, http.StatusInternalServerError, err)
			return
		}
		if t == nil {
			httpx.Error(w, http.StatusNotFound, errors.New("no committed transaction for this key"))
			return
		}
		httpx.JSON(w, http.StatusOK, t)
	})
	pushers := []string{"coordinator", "peer-*"}
	r.Handle("POST /v2/revocations", pushers, func(w http.ResponseWriter, req *http.Request) {
		var tp proto.TrustPush
		if err := httpx.Decode(req, &tp); err != nil {
			httpx.Error(w, http.StatusBadRequest, err)
			return
		}
		rc, err := l.Ingest(tp)
		if err != nil {
			httpx.Error(w, http.StatusConflict, err)
			return
		}
		httpx.JSON(w, http.StatusOK, rc)
	})
	r.Handle("POST /v2/trust/issuer-compromise", pushers, func(w http.ResponseWriter, req *http.Request) {
		var c proto.Signed[proto.IssuerCompromise]
		if err := httpx.Decode(req, &c); err != nil {
			httpx.Error(w, http.StatusBadRequest, err)
			return
		}
		rc, err := l.Ingest(proto.TrustPush{IssuerCompromise: &c})
		if err != nil {
			httpx.Error(w, http.StatusConflict, err)
			return
		}
		httpx.JSON(w, http.StatusOK, rc)
	})
	r.Handle("GET /metrics", []string{"monitor"}, func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		l.metrics.Range(func(k, v any) bool {
			l.tmu.RLock()
			fmt.Fprintf(w, "reclaim_ledger_%s_total %d\n", k, *(v.(*int64)))
			l.tmu.RUnlock()
			return true
		})
		tv := l.TrustView()
		fmt.Fprintf(w, "reclaim_ledger_trust_seq %v\n", tv["trust_seq"])
	})
	r.Handle("GET /healthz", []string{"*"}, func(w http.ResponseWriter, req *http.Request) {
		httpx.JSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	return r
}

func (l *Ledger) canRead(identity string) bool {
	for _, w := range l.o.Bundle().Trust.Workloads {
		if w.Identity == identity && contains(w.Permissions, "ledger:read") {
			return true
		}
	}
	return false
}
