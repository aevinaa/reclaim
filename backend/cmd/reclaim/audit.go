package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/phoenixmesh/phoenixmesh/internal/audit"
	"github.com/phoenixmesh/phoenixmesh/internal/ea"
	"github.com/phoenixmesh/phoenixmesh/internal/httpx"
	"github.com/phoenixmesh/phoenixmesh/internal/pki"
	"github.com/phoenixmesh/phoenixmesh/internal/sig"
	"github.com/phoenixmesh/phoenixmesh/services/coordinator"
)

// cmdAudit: `reclaim audit verify <export.json>` — the same check as the server,
// outside the coordinator, using checkpoints fetched from the peers themselves (§11).
func cmdAudit(args []string) error {
	if len(args) < 1 || args[0] != "verify" {
		return errors.New("usage: reclaim audit verify <export.json> [--dir deploy] [--peers peer-1=https://...,...] [--offline]")
	}
	fs := flag.NewFlagSet("audit verify", flag.ExitOnError)
	dir := fs.String("dir", "deploy", "deployment directory (EA documents and the audit-verifier certificate)")
	peers := fs.String("peers", "", "peer addresses (default: local profile ports)")
	offline := fs.Bool("offline", false, "use only checkpoints contained in the export (no peer contact)")
	pos := parseInterspersed(fs, args[1:])
	if len(pos) != 1 {
		return errors.New("export file required")
	}
	b, err := os.ReadFile(pos[0])
	if err != nil {
		return err
	}
	var exp audit.Export
	if err := json.Unmarshal(b, &exp); err != nil {
		return err
	}
	l := layout{*dir}
	bundle, err := ea.LoadBundle(l.public())
	if err != nil {
		return err
	}
	pub, err := sig.DecodePublic(bundle.Trust.AuditPublicKey)
	if err != nil {
		return err
	}
	anchors := append([]audit.AnchoredCheckpoint(nil), exp.Checkpoints...)
	if !*offline {
		m, err := pki.Load(l.secrets("audit-verifier"), filepath.Join(l.public(), ea.FileServiceCA))
		if err != nil {
			return err
		}
		cl := httpx.Client(m, 3*time.Second)
		addrs := map[string]string{}
		for _, p := range peerIDs {
			addrs[p] = url(PortPeerHTTP + nodeIndex(p))
		}
		for _, kv := range strings.Split(*peers, ",") {
			if k, v, ok := strings.Cut(strings.TrimSpace(kv), "="); ok {
				addrs[k] = v
			}
		}
		got := 0
		for id, a := range addrs {
			var as []audit.AnchoredCheckpoint
			if err := httpx.Do(context.Background(), cl, http.MethodGet, a+"/v2/checkpoints", nil, &as, nil); err != nil {
				fmt.Fprintf(os.Stderr, "  %s: unreachable (%v)\n", id, err)
				continue
			}
			got++
			anchors = append(anchors, as...)
		}
		fmt.Fprintf(os.Stderr, "fetched checkpoints from %d peer(s)\n", got)
	}
	res := audit.Verify(exp.Events, pub, bundle, coordinator.MergeAnchors(anchors))
	out, _ := json.MarshalIndent(res, "", "  ")
	fmt.Println(string(out))
	if res.Status == audit.Invalid {
		os.Exit(3)
	}
	return nil
}

// cmdHealthcheck is used by Docker healthchecks: GET <url>/healthz with this service's mTLS identity.
func cmdHealthcheck(args []string) error {
	if len(args) == 2 && args[0] == "--console" {
		// The gateway's console port: HTTPS with the console certificate (no client certificate).
		b, err := os.ReadFile(filepath.Join(os.Getenv("RECLAIM_PUBLIC"), ea.FileConsoleCA))
		if err != nil {
			return err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(b) {
			return errors.New("console CA unreadable")
		}
		cl := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13, ServerName: "localhost"}}}
		resp, err := cl.Get(strings.TrimRight(args[1], "/") + "/healthz")
		if err != nil {
			return err
		}
		resp.Body.Close()
		if resp.StatusCode >= 300 {
			return fmt.Errorf("gateway health: %d", resp.StatusCode)
		}
		return nil
	}
	if len(args) != 1 {
		return errors.New("usage: reclaim healthcheck [--console] https://host:port")
	}
	m, err := pki.Load(os.Getenv("RECLAIM_SECRETS"), filepath.Join(os.Getenv("RECLAIM_PUBLIC"), ea.FileServiceCA))
	if err != nil {
		return err
	}
	return httpx.Do(context.Background(), httpx.Client(m, 3*time.Second), http.MethodGet, strings.TrimRight(args[0], "/")+"/healthz", nil, nil, nil)
}

func fileDigestHex(path string) (string, error) {
	if path == "" {
		return "", errors.New("path required")
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}
