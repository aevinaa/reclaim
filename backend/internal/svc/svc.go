// Package svc is the common start-up of every RECLAIM service: environment,
// mTLS material, the EA bundle with anti-rollback, the policy engine and the
// outbound mTLS client. There is no fallback: any missing or invalid key,
// certificate, document or policy bundle is a start-up error (§5.1, §14).
package svc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/phoenixmesh/phoenixmesh/internal/ea"
	"github.com/phoenixmesh/phoenixmesh/internal/httpx"
	"github.com/phoenixmesh/phoenixmesh/internal/pki"
	"github.com/phoenixmesh/phoenixmesh/internal/policy"
)

// Env is read from RECLAIM_* variables (identical names in Docker and local mode).
type Env struct {
	Identity  string            // RECLAIM_SERVICE
	Secrets   string            // RECLAIM_SECRETS   own secret directory only
	Public    string            // RECLAIM_PUBLIC    EA documents, CA certificate
	PolicyDir string            // RECLAIM_POLICY    Rego bundle directory
	State     string            // RECLAIM_STATE     own state directory
	Listen    string            // RECLAIM_LISTEN    host:port
	Addrs     map[string]string // RECLAIM_ADDRS     identity=https://host:port,...
	Lab       bool              // RECLAIM_LAB_MODE=true
}

func LoadEnv() (*Env, error) {
	e := &Env{Identity: os.Getenv("RECLAIM_SERVICE"), Secrets: os.Getenv("RECLAIM_SECRETS"), Public: os.Getenv("RECLAIM_PUBLIC"),
		PolicyDir: os.Getenv("RECLAIM_POLICY"), State: os.Getenv("RECLAIM_STATE"), Listen: os.Getenv("RECLAIM_LISTEN"),
		Lab: os.Getenv("RECLAIM_LAB_MODE") == "true", Addrs: map[string]string{}}
	for k, v := range map[string]string{"RECLAIM_SERVICE": e.Identity, "RECLAIM_SECRETS": e.Secrets, "RECLAIM_PUBLIC": e.Public,
		"RECLAIM_STATE": e.State, "RECLAIM_LISTEN": e.Listen} {
		if v == "" {
			return nil, fmt.Errorf("%s is required", k)
		}
	}
	for _, kv := range strings.Split(os.Getenv("RECLAIM_ADDRS"), ",") {
		kv = strings.TrimSpace(kv)
		if kv == "" {
			continue
		}
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			return nil, fmt.Errorf("RECLAIM_ADDRS: bad entry %q", kv)
		}
		e.Addrs[strings.TrimSpace(k)] = strings.TrimRight(strings.TrimSpace(v), "/")
	}
	return e, nil
}

func (e *Env) Addr(id string) (string, error) {
	a, ok := e.Addrs[id]
	if !ok {
		return "", fmt.Errorf("no address configured for %s (RECLAIM_ADDRS)", id)
	}
	return a, nil
}

// Base holds what every service needs.
type Base struct {
	Env    *Env
	TLS    *pki.Material
	Client *http.Client
	EA     *ea.Watcher
	Policy *policy.Engine
}

func versionsPath(state string) string { return filepath.Join(state, "ea-versions.json") }

// Start loads TLS, the EA bundle (with anti-rollback) and, if needed, the policy bundle.
func Start(ctx context.Context, needPolicy bool) (*Base, error) {
	env, err := LoadEnv()
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(env.State, 0o700); err != nil {
		return nil, err
	}
	m, err := pki.Load(env.Secrets, filepath.Join(env.Public, ea.FileServiceCA))
	if err != nil {
		return nil, err
	}
	if m.Identity != env.Identity {
		return nil, fmt.Errorf("certificate identity %q does not match RECLAIM_SERVICE %q", m.Identity, env.Identity)
	}
	var stored ea.Versions
	if b, err := os.ReadFile(versionsPath(env.State)); err == nil {
		if err := json.Unmarshal(b, &stored); err != nil {
			return nil, fmt.Errorf("corrupted %s: %w", versionsPath(env.State), err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	w, err := ea.NewWatcher(env.Public, stored, func(v ea.Versions) error { return writeDurable(versionsPath(env.State), v) })
	if err != nil {
		return nil, err
	}
	b := &Base{Env: env, TLS: m, Client: httpx.Client(m, 5*time.Second), EA: w}
	if needPolicy {
		if env.PolicyDir == "" {
			return nil, errors.New("RECLAIM_POLICY is required")
		}
		b.Policy, err = policy.Load(ctx, env.PolicyDir, w.Get().Trust.PolicyBundleHash)
		if err != nil {
			return nil, err
		}
	}
	stop := make(chan struct{})
	go func() { <-ctx.Done(); close(stop) }()
	go w.Run(stop, 5*time.Second, func(err error) { slog.Warn("EA document reload refused", "err", err) })
	return b, nil
}

// writeDurable writes JSON atomically with fsync.
func writeDurable(path string, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	f.Close()
	return os.Rename(tmp, path)
}

// Logger configures structured JSON logs tagged with the service identity.
func Logger(identity string) {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo})).With("service", identity))
}
