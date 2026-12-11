// Command phoenix runs one RECLAIM service, selected by PHOENIX_MODE:
// coordinator | gateway | peer | ledger | payment | normal-iam.
// Every service requires its own keys, certificates and the EA documents;
// there is no demo or plaintext mode.
package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/phoenixmesh/phoenixmesh/internal/svc"
	"github.com/phoenixmesh/phoenixmesh/services/coordinator"
	"github.com/phoenixmesh/phoenixmesh/services/gateway"
	"github.com/phoenixmesh/phoenixmesh/services/ledger"
	"github.com/phoenixmesh/phoenixmesh/services/normaliam"
	"github.com/phoenixmesh/phoenixmesh/services/payment"
	"github.com/phoenixmesh/phoenixmesh/services/peer"
)

var Version = "v2.0.0-dev"

func main() {
	mode := os.Getenv("PHOENIX_MODE")
	if len(os.Args) > 1 && os.Args[1] == "version" {
		fmt.Println("phoenix", Version)
		return
	}
	svc.Logger(os.Getenv("RECLAIM_SERVICE"))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	run := map[string]func(context.Context) error{
		"coordinator": coordinator.Run, "gateway": gateway.Run, "peer": peer.Run, "ledger": ledger.Run,
		"payment": payment.Run, "normal-iam": normaliam.Run,
	}[mode]
	if run == nil {
		fmt.Fprintln(os.Stderr, "PHOENIX_MODE must be one of: coordinator gateway peer ledger payment normal-iam")
		os.Exit(2)
	}
	if err := run(ctx); err != nil {
		slog.Error("service stopped", "mode", mode, "err", err)
		os.Exit(1)
	}
}
