package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"github.com/phoenixmesh/phoenixmesh/internal/ea"
	"github.com/phoenixmesh/phoenixmesh/internal/sig"
	"github.com/phoenixmesh/phoenixmesh/internal/svc"
	"github.com/phoenixmesh/phoenixmesh/services/peer"
)

func serviceEnv(t *testing.T, dir, id string) {
	t.Setenv("RECLAIM_SERVICE", id)
	t.Setenv("RECLAIM_SECRETS", filepath.Join(dir, "secrets", id))
	t.Setenv("RECLAIM_PUBLIC", filepath.Join(dir, "public"))
	t.Setenv("RECLAIM_POLICY", "../../policy")
	t.Setenv("RECLAIM_STATE", filepath.Join(t.TempDir(), "state"))
	t.Setenv("RECLAIM_LISTEN", "127.0.0.1:0")
	t.Setenv("RECLAIM_ADDRS", "")
}

// B8: every service refuses to start on a missing key, bad permissions, an
// identity that does not match its certificate, a bad EA signature and a manifest
// rollback; a peer also refuses a key that does not match the manifest.
func TestServiceStartRefusals(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	start := func() error { _, err := svc.Start(ctx, false); return err }

	t.Run("baseline starts", func(t *testing.T) {
		dir := initDir(t)
		serviceEnv(t, dir, "peer-1")
		if err := start(); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("missing key", func(t *testing.T) {
		dir := initDir(t)
		serviceEnv(t, dir, "peer-1")
		_ = os.Remove(filepath.Join(dir, "secrets", "peer-1", "tls.key"))
		if start() == nil {
			t.Fatal("started without its TLS key")
		}
	})
	t.Run("bad permissions", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("ACL case is covered by sig.CheckPrivatePermissions on Windows")
		}
		dir := initDir(t)
		serviceEnv(t, dir, "peer-1")
		_ = os.Chmod(filepath.Join(dir, "secrets", "peer-1", "tls.key"), 0o644)
		if start() == nil {
			t.Fatal("started with a world-readable key")
		}
	})
	t.Run("identity mismatch", func(t *testing.T) {
		dir := initDir(t)
		serviceEnv(t, dir, "peer-2")
		t.Setenv("RECLAIM_SECRETS", filepath.Join(dir, "secrets", "peer-1"))
		if start() == nil {
			t.Fatal("peer-2 started with peer-1's certificate")
		}
	})
	t.Run("bad EA signature", func(t *testing.T) {
		dir := initDir(t)
		serviceEnv(t, dir, "peer-1")
		mf := filepath.Join(dir, "public", ea.FileManifest)
		raw, _ := os.ReadFile(mf)
		_ = os.WriteFile(mf, regexp.MustCompile(`"threshold":\s*3`).ReplaceAll(raw, []byte(`"threshold": 2`)), 0o644)
		if start() == nil {
			t.Fatal("started with a tampered manifest")
		}
	})
	t.Run("manifest rollback", func(t *testing.T) {
		dir := initDir(t)
		serviceEnv(t, dir, "peer-1")
		state := os.Getenv("RECLAIM_STATE")
		_ = os.MkdirAll(state, 0o700)
		// The service has already seen manifest v7; the directory holds v1.
		b, _ := json.Marshal(ea.Versions{Manifest: 7, Directory: 1, Trust: 1, Capsules: 1})
		_ = os.WriteFile(filepath.Join(state, "ea-versions.json"), b, 0o600)
		err := start()
		if err == nil || !strings.Contains(strings.ToLower(err.Error()), "rollback") && !strings.Contains(err.Error(), "older") {
			t.Fatalf("started with an older manifest than it had seen: %v", err)
		}
	})
	t.Run("peer key not in manifest", func(t *testing.T) {
		dir := initDir(t)
		serviceEnv(t, dir, "peer-1")
		_, priv, _ := sig.NewKey()
		p := filepath.Join(dir, "secrets", "peer-1", "identity.key")
		_ = os.Remove(p)
		if err := sig.WritePrivate(p, priv); err != nil {
			t.Fatal(err)
		}
		err := peer.Run(ctx)
		if err == nil || !strings.Contains(err.Error(), "does not match the membership manifest") {
			t.Fatalf("peer with a foreign identity key: %v", err)
		}
	})
}
