package main

import (
	"crypto/ed25519"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/phoenixmesh/phoenixmesh/internal/ea"
	"github.com/phoenixmesh/phoenixmesh/internal/mesh"
	"github.com/phoenixmesh/phoenixmesh/internal/pki"
	"github.com/phoenixmesh/phoenixmesh/internal/policy"
	"github.com/phoenixmesh/phoenixmesh/internal/sig"
)

// Service identities with mTLS certificates.
var identities = []string{"coordinator", "gateway", "peer-1", "peer-2", "peer-3", "peer-4", "peer-5",
	"ledger-service", "payment-api", "normal-iam", "reporting-api", "monitor", "audit-verifier"}

var peerIDs = []string{"peer-1", "peer-2", "peer-3", "peer-4", "peer-5"}

const iamKid = "normal-iam-1"

type layout struct{ dir string }

func (l layout) secrets(id string) string { return filepath.Join(l.dir, "secrets", id) }
func (l layout) public() string           { return filepath.Join(l.dir, "public") }
func (l layout) state(id string) string   { return filepath.Join(l.dir, "state", id) }
func (l layout) run() string              { return filepath.Join(l.dir, "run") }
func (l layout) logs() string             { return filepath.Join(l.dir, "logs") }
func (l layout) eaKey() string            { return filepath.Join(l.dir, "secrets", "ea", "ea.key") }

func writePub(path string, pub ed25519.PublicKey) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(sig.EncodePublic(pub)+"\n"), 0o644)
}

func newServiceKey(path string) (ed25519.PublicKey, error) {
	pub, priv, err := sig.NewKey()
	if err != nil {
		return nil, err
	}
	if err := sig.WritePrivate(path, priv); err != nil {
		return nil, err
	}
	clear(priv)
	return pub, nil
}

// cmdInit generates every key, certificate and the first EA documents (§5.1, §5.3).
func cmdInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	dir := fs.String("dir", "deploy", "deployment directory")
	policyDir := fs.String("policy", filepath.Join("backend", "policy"), "Rego policy bundle directory")
	_ = fs.Parse(args)
	l := layout{*dir}
	if _, err := os.Stat(filepath.Join(*dir, "secrets")); err == nil {
		return fmt.Errorf("%s already exists; refusing to overwrite keys (move it away to re-initialise)", filepath.Join(*dir, "secrets"))
	}
	bundleHash, err := policy.BundleHash(*policyDir)
	if err != nil {
		return fmt.Errorf("policy bundle: %w", err)
	}
	for _, d := range []string{filepath.Join(*dir, "secrets"), l.public(), l.run(), l.logs(), filepath.Join(*dir, "state")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
	}
	// EA root key.
	eaPub, eaPriv, err := sig.NewKey()
	if err != nil {
		return err
	}
	if err := sig.WritePrivate(l.eaKey(), eaPriv); err != nil {
		return err
	}
	if err := writePub(filepath.Join(l.public(), ea.FileEAPub), eaPub); err != nil {
		return err
	}
	// Service CA and certificates.
	ca, err := pki.NewCA("RECLAIM service CA")
	if err != nil {
		return err
	}
	caKey, _ := ca.KeyPEM()
	if err := sig.WriteSecretFile(filepath.Join(*dir, "secrets", "ca", "ca.key"), caKey); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(l.public(), ea.FileServiceCA), ca.CertPEM(), 0o644); err != nil {
		return err
	}
	for _, id := range identities {
		cert, key, err := ca.Issue(id, []string{id, "localhost"}, []net.IP{net.ParseIP("127.0.0.1")}, 2*365*24*time.Hour)
		if err != nil {
			return err
		}
		if err := sig.WriteSecretFile(filepath.Join(l.secrets(id), "tls.key"), key); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(l.secrets(id), "tls.crt"), cert, 0o644); err != nil {
			return err
		}
	}
	// Console CA + browser certificate for the gateway (separate CA, §5.1).
	cca, err := pki.NewCA("RECLAIM console CA")
	if err != nil {
		return err
	}
	ccaKey, _ := cca.KeyPEM()
	if err := sig.WriteSecretFile(filepath.Join(*dir, "secrets", "ca", "console-ca.key"), ccaKey); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(l.public(), ea.FileConsoleCA), cca.CertPEM(), 0o644); err != nil {
		return err
	}
	hc, hk, err := cca.Issue("localhost", []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")}, 365*24*time.Hour)
	if err != nil {
		return err
	}
	if err := sig.WriteSecretFile(filepath.Join(l.secrets("gateway"), "https.key"), hk); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(l.secrets("gateway"), "https.crt"), hc, 0o644); err != nil {
		return err
	}
	// Per-service signing keys.
	var peers []ea.PeerEntry
	for _, id := range peerIDs {
		pub, err := newServiceKey(filepath.Join(l.secrets(id), "identity.key"))
		if err != nil {
			return err
		}
		lid, err := mesh.Libp2pID(pub)
		if err != nil {
			return err
		}
		peers = append(peers, ea.PeerEntry{ID: id, PublicKey: sig.EncodePublic(pub), Libp2pID: lid,
			Capabilities: []string{ea.CapWitness, ea.CapSigner}, Status: ea.StatusActive})
	}
	auditPub, err := newServiceKey(filepath.Join(l.secrets("coordinator"), "audit.key"))
	if err != nil {
		return err
	}
	receiptPub, err := newServiceKey(filepath.Join(l.secrets("ledger-service"), "receipt.key"))
	if err != nil {
		return err
	}
	iamPub, err := newServiceKey(filepath.Join(l.secrets("normal-iam"), "signer.key"))
	if err != nil {
		return err
	}
	assertPub, err := newServiceKey(filepath.Join(l.secrets("gateway"), "assertion.key"))
	if err != nil {
		return err
	}
	now := ea.NowString()
	man := ea.Manifest{Version: 1, IssuedAt: now, Threshold: ea.Threshold, Peers: peers}
	dir1 := ea.Directory{Version: 1, IssuedAt: now, Operators: []ea.Operator{}}
	tc := ea.TrustConfig{Version: 1, IssuedAt: now, NormalIAMKeys: []ea.IAMKey{{Kid: iamKid, PublicKey: sig.EncodePublic(iamPub), NotBefore: now}},
		LedgerReceiptKey: sig.EncodePublic(receiptPub), AuditPublicKey: sig.EncodePublic(auditPub), GatewayAssertionKey: sig.EncodePublic(assertPub),
		PolicyBundleHash: bundleHash, MaxEpochLifetimeSec: 600, MaxCredentialTTLSec: 120, ClockSkewSec: 30, ResourceNames: []string{"ledger"},
		Workloads: map[string]ea.Workload{
			"PaymentService":  {Identity: "payment-api", Permissions: []string{"ledger:read", "ledger:write"}},
			"ReadOnlyService": {Identity: "reporting-api", Permissions: []string{"ledger:read"}},
		}}
	if err := writeSigned(l, eaPriv, "membership", man, ea.FileManifest); err != nil {
		return err
	}
	if err := writeSigned(l, eaPriv, "operators", dir1, ea.FileDirectory); err != nil {
		return err
	}
	if err := writeSigned(l, eaPriv, "trust-config", tc, ea.FileTrust); err != nil {
		return err
	}
	if err := ea.WriteJSON(filepath.Join(l.public(), ea.FileCapsules), []ea.Envelope{}); err != nil {
		return err
	}
	if err := ea.WriteJSON(filepath.Join(l.public(), "payment-config.json"), map[string]any{"workload": "payment-api", "resource": "ledger", "max_amount_cents": 100000000}); err != nil {
		return err
	}
	clear(eaPriv)
	fmt.Printf(`Initialised %s
  EA public key fingerprint: %s
  policy bundle hash:        %s
  peers: %d (threshold %d), normal-IAM kid: %s

Next steps:
  1. Each operator runs 'reclaim sign init --id <name>' on their own machine and sends you the public key.
  2. reclaim ea enroll-operator --id alice --name "Alice" --roles RecoveryOperator --key <pubkey>   (prompts for a login password)
  3. reclaim ea capsule create --binary <path to phoenix binary> --config %s
  4. MOVE %s OFFLINE when enrolment is done. No service ever reads it.
Private keys were written to files and were not printed.
`, *dir, sig.Fingerprint(eaPub), bundleHash, len(peers), ea.Threshold, iamKid, filepath.Join(l.public(), "payment-config.json"), l.eaKey())
	return nil
}

func writeSigned(l layout, key ed25519.PrivateKey, typ string, doc any, file string) error {
	env, err := ea.SignDoc(key, typ, doc)
	if err != nil {
		return err
	}
	return ea.WriteJSON(filepath.Join(l.public(), file), env)
}

var errNoEAKey = errors.New("EA key not found (pass --ea-key; it should live offline)")
