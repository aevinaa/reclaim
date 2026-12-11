package gateway

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/phoenixmesh/phoenixmesh/internal/httpx"
	"github.com/phoenixmesh/phoenixmesh/internal/sig"
	"github.com/phoenixmesh/phoenixmesh/internal/svc"
)

// Run starts the HTTPS gateway. Browser TLS uses the console certificate
// (secrets/gateway/https.{crt,key}); service calls use mTLS identity "gateway".
func Run(ctx context.Context) error {
	base, err := svc.Start(ctx, true)
	if err != nil {
		return err
	}
	env := base.Env
	key, err := sig.ReadPrivate(filepath.Join(env.Secrets, "assertion.key"))
	if err != nil {
		return err
	}
	if pub, err := sig.DecodePublic(base.EA.Get().Trust.GatewayAssertionKey); err != nil || !pub.Equal(key.Public()) {
		return errors.New("assertion key does not match the trust config")
	}
	if err := sig.CheckPrivatePermissions(filepath.Join(env.Secrets, "https.key")); err != nil {
		return err
	}
	cert, err := tls.LoadX509KeyPair(filepath.Join(env.Secrets, "https.crt"), filepath.Join(env.Secrets, "https.key"))
	if err != nil {
		return err
	}
	coord, err := env.Addr("coordinator")
	if err != nil {
		return err
	}
	pay, err := env.Addr("payment-api")
	if err != nil {
		return err
	}
	origin := os.Getenv("GATEWAY_ORIGIN")
	if origin == "" {
		origin = "https://127.0.0.1:8443,https://localhost:8443"
	}
	stream := httpx.Client(base.TLS, 0)
	g := New(Options{Bundle: base.EA.Get, Allow: func(pkg string, in any) bool { return base.Policy.Allow(ctx, pkg, in) }, AssertionKey: key,
		Coordinator: coord, Payment: pay, Client: httpx.Client(base.TLS, 15*time.Second), StreamClient: stream,
		ConsoleDir: os.Getenv("RECLAIM_CONSOLE"), Origin: origin, Lab: env.Lab})
	go g.Sweep(ctx)
	srv := &http.Server{Addr: env.Listen, Handler: g.Handler(), ReadHeaderTimeout: 5 * time.Second,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}}}
	ln, err := net.Listen("tcp", env.Listen)
	if err != nil {
		return err
	}
	go func() {
		<-ctx.Done()
		c, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(c)
	}()
	err = srv.ServeTLS(ln, "", "")
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
