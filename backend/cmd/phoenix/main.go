package main

import (
	"context"
	"github.com/phoenixmesh/phoenixmesh/apps/ledger"
	"github.com/phoenixmesh/phoenixmesh/apps/normaliam"
	"github.com/phoenixmesh/phoenixmesh/apps/payment"
	"github.com/phoenixmesh/phoenixmesh/phoenix/coordinator"
	"github.com/phoenixmesh/phoenixmesh/phoenix/peer"
	"log/slog"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"
)

func env(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}
func main() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, nil)))
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	mode := env("PHOENIX_MODE", "coordinator")
	addr := env("LISTEN_ADDR", ":8080")
	settings, err := loadSettings(mode)
	if err != nil {
		slog.Error("invalid service configuration", "error", err)
		os.Exit(1)
	}
	switch mode {
	case "coordinator":
		urls := map[string]string{}
		for i := 1; i <= 5; i++ {
			id := "peer-" + strconv.Itoa(i)
			urls[id] = env("PEER_"+strconv.Itoa(i)+"_URL", "http://"+id+":8080")
		}
		cfg := coordinator.Config{IAMURL: env("IAM_URL", "http://normal-iam:8080"), PaymentURL: env("PAYMENT_URL", "http://payment-api:8080"), OPAURL: env("OPA_URL", "http://opa:8181"), PeerURLs: urls, Threshold: 3, EpochTTL: 10 * time.Minute, CredentialTTL: 60 * time.Second, Members: settings.members, MemberKeys: settings.memberKeys, AuditPrivate: settings.auditPrivate}
		cfg.RequireChallenges = true
		cfg.AutoRecovery = env("PHOENIX_AUTO_RECOVERY", "true") == "true"
		cfg.OllamaURL = os.Getenv("OLLAMA_URL")
		cfg.OllamaModel = env("OLLAMA_MODEL", "llama3.2:3b")
		err = coordinator.New(cfg).Run(ctx, addr, settings.security)
	case "peer":
		err = peer.New(env("PEER_ID", "peer-1"), env("COORDINATOR_URL", "http://coordinator:8080"), settings.peerSeed, settings.memberKeys).Run(ctx, addr, settings.security)
	case "normal-iam":
		err = normaliam.NewWithKey(settings.normalPrivate, 15*time.Second).Run(ctx, addr, settings.security)
	case "payment":
		err = payment.New(env("IAM_URL", "http://normal-iam:8080"), env("COORDINATOR_URL", "http://coordinator:8080"), env("LEDGER_URL", "http://ledger-service:8080")).Run(ctx, addr, settings.security)
	case "ledger":
		err = ledger.New(env("COORDINATOR_URL", "http://coordinator:8080"), env("DATABASE_URL", ""), ledger.Config{MemberKeys: settings.memberKeys, NormalPublic: settings.normalPublic}).Run(ctx, addr, settings.security)
	default:
		slog.Error("unknown mode", "mode", mode)
		os.Exit(2)
	}
	if err != nil {
		slog.Error("service failed", "error", err)
		os.Exit(1)
	}
}
