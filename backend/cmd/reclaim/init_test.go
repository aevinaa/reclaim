package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"github.com/phoenixmesh/phoenixmesh/internal/ea"
	"github.com/phoenixmesh/phoenixmesh/internal/sig"
)

func initDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "deploy")
	if err := cmdInit([]string{"--dir", dir, "--policy", "../../policy"}); err != nil {
		t.Fatal(err)
	}
	return dir
}

func privateFiles(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	_ = filepath.WalkDir(filepath.Join(dir, "secrets"), func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && (strings.HasSuffix(p, ".key") || strings.HasSuffix(p, ".seed")) {
			b, _ := os.ReadFile(p)
			rel, _ := filepath.Rel(dir, p)
			out[rel] = b
		}
		return nil
	})
	return out
}

// B1, B2, B3: random keys, no overwrite, private permissions.
func TestInit_RandomKeysNoOverwritePermissions(t *testing.T) {
	a, b := initDir(t), initDir(t)
	ka, kb := privateFiles(t, a), privateFiles(t, b)
	if len(ka) < len(identities)+2 {
		t.Fatalf("only %d private files", len(ka))
	}
	seen := map[string]string{}
	for name, v := range ka {
		if bytes.Equal(v, kb[name]) {
			t.Fatalf("%s identical across two inits", name)
		}
		if prev, dup := seen[string(v)]; dup {
			t.Fatalf("%s equals %s", name, prev)
		}
		seen[string(v)] = name
		if err := sig.CheckPrivatePermissions(filepath.Join(a, name)); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if runtime.GOOS != "windows" {
			st, _ := os.Stat(filepath.Join(a, name))
			if st.Mode().Perm() != 0o600 {
				t.Fatalf("%s mode %v", name, st.Mode().Perm())
			}
		}
	}
	if err := cmdInit([]string{"--dir", a, "--policy", "../../policy"}); err == nil || !strings.Contains(err.Error(), "refusing") {
		t.Fatalf("second init: %v", err)
	}
	if !bytes.Equal(privateFiles(t, a)[filepath.Join("secrets", "ea", "ea.key")], ka[filepath.Join("secrets", "ea", "ea.key")]) {
		t.Fatal("EA key changed by the refused init")
	}
	// The EA documents verify and start at version 1.
	bun, err := ea.LoadBundle(filepath.Join(a, "public"))
	if err != nil {
		t.Fatal(err)
	}
	if bun.Manifest.Version != 1 || len(bun.Manifest.Peers) != 5 || bun.Manifest.Threshold != 3 {
		t.Fatalf("manifest %+v", bun.Manifest)
	}
}

// B9: EA operations produce new, EA-signed, versioned documents.
func TestEA_VersionedDocuments(t *testing.T) {
	dir := initDir(t)
	pub, _, _ := sig.NewKey()
	r, w, _ := os.Pipe()
	_, _ = w.WriteString("a long enough password\n")
	w.Close()
	old := os.Stdin
	os.Stdin = r
	defer func() { os.Stdin = old }()
	if err := cmdEA([]string{"enroll-operator", "--dir", dir, "--id", "alice", "--name", "Alice", "--roles", ea.RoleRecoveryOperator, "--key", sig.EncodePublic(pub), "--password-stdin"}); err != nil {
		t.Fatal(err)
	}
	b, err := ea.LoadBundle(filepath.Join(dir, "public"))
	if err != nil {
		t.Fatal(err)
	}
	if b.Directory.Version != 2 || len(b.Directory.Operators) != 1 {
		t.Fatalf("directory v%d %d operators", b.Directory.Version, len(b.Directory.Operators))
	}
	if err := cmdEA([]string{"revoke-peer", "peer-5", "--dir", dir, "--reason", "test"}); err != nil {
		t.Fatal(err)
	}
	b, _ = ea.LoadBundle(filepath.Join(dir, "public"))
	if b.Manifest.Version != 2 {
		t.Fatalf("manifest v%d", b.Manifest.Version)
	}
	for _, p := range b.Manifest.Peers {
		if p.ID == "peer-5" && p.Status == ea.StatusActive {
			t.Fatal("peer-5 still active")
		}
	}
	// Tampering with a signed document is detected.
	mf := filepath.Join(dir, "public", ea.FileManifest)
	raw, _ := os.ReadFile(mf)
	tampered := regexp.MustCompile(`"threshold":\s*3`).ReplaceAll(raw, []byte(`"threshold": 1`))
	if bytes.Equal(tampered, raw) {
		t.Fatal("test could not find the threshold to tamper with")
	}
	_ = os.WriteFile(mf, tampered, 0o644)
	if _, err := ea.LoadBundle(filepath.Join(dir, "public")); err == nil {
		t.Fatal("tampered manifest accepted")
	}
}

// B5, B11, C2: no deterministic keys or demo fallbacks in runtime code; the EA key
// is never given to a service.
func TestRepositoryInvariants(t *testing.T) {
	root := filepath.Join("..", "..")
	banned := []string{"DeterministicKey", "PHOENIX_TLS_MODE", "PHOENIX_DEMO"}
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		b, _ := os.ReadFile(p)
		// The only InsecureSkipVerify allowed replaces host-name checking with
		// VerifyConnection (chain verification against the service CA).
		if bytes.Contains(b, []byte("InsecureSkipVerify: true")) && (filepath.Base(p) != "pki.go" || !bytes.Contains(b, []byte("VerifyConnection:"))) {
			t.Errorf("%s disables TLS verification", p)
		}
		for _, s := range banned {
			if bytes.Contains(b, []byte(s)) {
				t.Errorf("%s contains %q", p, s)
			}
		}
		return nil
	})
	compose, err := os.ReadFile(filepath.Join(root, "..", "docker-compose.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(compose, []byte("secrets/ea")) || bytes.Contains(compose, []byte("subpath: secrets }")) {
		t.Fatal("docker-compose.yml mounts the EA key or the whole secrets tree into a service")
	}
	local, _ := os.ReadFile("local.go")
	if bytes.Contains(local, []byte("eaKey")) {
		t.Fatal("the local launcher references the EA key")
	}
}

// B6: none of the keys created by init equals a key derived from the v1 public
// labels (sha256("PHOENIXMESH-DEMO-ONLY:" + label)); such keys are therefore
// rejected everywhere, because only the EA-signed keys are trusted.
func TestInit_NoV1DemoKeys(t *testing.T) {
	dir := initDir(t)
	b, err := ea.LoadBundle(filepath.Join(dir, "public"))
	if err != nil {
		t.Fatal(err)
	}
	trusted := map[string]string{"audit": b.Trust.AuditPublicKey, "receipt": b.Trust.LedgerReceiptKey, "assertion": b.Trust.GatewayAssertionKey}
	for _, k := range b.Trust.NormalIAMKeys {
		trusted["iam:"+k.Kid] = k.PublicKey
	}
	for _, p := range b.Manifest.Peers {
		trusted["peer:"+p.ID] = p.PublicKey
	}
	labels := []string{"normal-iam", "audit", "audit-signer", "ledger", "ledger-service", "coordinator", "gateway", "payment-api"}
	for i := 1; i <= 5; i++ {
		labels = append(labels, fmt.Sprintf("peer-%d", i), fmt.Sprintf("peer%d", i))
	}
	for _, l := range labels {
		seed := sha256.Sum256([]byte("PHOENIXMESH-DEMO-ONLY:" + l))
		v1 := sig.EncodePublic(ed25519.NewKeyFromSeed(seed[:]).Public().(ed25519.PublicKey))
		for name, k := range trusted {
			if k == v1 {
				t.Fatalf("%s is the v1 demo key for label %q", name, l)
			}
		}
	}
	if len(trusted) < 9 {
		t.Fatalf("only %d trusted keys checked", len(trusted))
	}
}
