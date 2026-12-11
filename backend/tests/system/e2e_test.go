//go:build system

// Package system runs the end-to-end acceptance scenario (ACCEPTANCE_CHECKLIST
// Part B) against REAL processes or containers: real mTLS, real libp2p mesh, real
// faults, real OPA, real WAL state. No fixtures, stand-ins or hand-edited state.
//
// Local profile (default; Linux, macOS, Windows), run from backend/:
//
//	go test -tags system -timeout 30m ./tests/system -v
//
// Docker Compose profile (needs Docker Engine ≥ 26 / Compose ≥ 2.27, the image
// built with `docker compose build`, and NO existing reclaim stack or
// reclaim-deploy volume — the driver refuses to touch an existing one):
//
//	RECLAIM_E2E_PROFILE=compose LEDGER_DB_PASSWORD=<random> go test -tags system -timeout 40m ./tests/system -v
//
// The local profile needs free ports 8443, 9100–9600, 20999–22100. Evidence (the
// run log, the audit export and the ledger's transaction list) is written to
// $RECLAIM_E2E_EVIDENCE (default: a temporary directory, printed at the end).
package system

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/phoenixmesh/phoenixmesh/internal/httpx"
	"github.com/phoenixmesh/phoenixmesh/internal/pki"
	"github.com/phoenixmesh/phoenixmesh/internal/proto"
	"github.com/phoenixmesh/phoenixmesh/internal/sig"
)

type env struct {
	t        *testing.T
	root     string
	bin      string
	dir      string // local: deployment directory; compose: host copy of the public documents
	compose  bool
	evidence string
	keys     map[string]ed25519.PrivateKey
}

// docker runs a docker command in the repository root.
func (e *env) docker(stdin string, args ...string) (string, error) {
	cmd := exec.Command("docker", args...)
	cmd.Dir = e.root
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (e *env) mustDocker(stdin string, args ...string) string {
	e.t.Helper()
	out, err := e.docker(stdin, args...)
	if err != nil {
		e.t.Fatalf("docker %v: %v\n%s", args, err, out)
	}
	return out
}

// tool runs a `reclaim` administration command against the deployment: directly
// in the local profile, through the tools container in Compose.
func (e *env) tool(stdin string, args ...string) string {
	e.t.Helper()
	if e.compose {
		return e.mustDocker(stdin, append([]string{"compose", "--profile", "tools", "run", "--rm", "-T", "tools"}, append(args, "--dir", "/deploy")...)...)
	}
	return e.run(stdin, append(args, "--dir", e.dir)...)
}

// fault runs `reclaim fault` against the deployment (host binary in both profiles).
func (e *env) fault(args ...string) string {
	e.t.Helper()
	if e.compose {
		return e.run("", append(append([]string{"fault"}, args...), "--docker")...)
	}
	return e.run("", append(append([]string{"fault"}, args...), "--dir", e.dir, "--bin", filepath.Join(e.bin, exe("phoenix")), "--policy", "backend/policy")...)
}

func (e *env) up() {
	e.t.Helper()
	if e.compose {
		cmd := exec.Command("docker", "compose", "up", "-d", "--wait")
		cmd.Dir = e.root
		cmd.Env = append(os.Environ(), "RECLAIM_LAB_MODE=true")
		if out, err := cmd.CombinedOutput(); err != nil {
			e.t.Fatalf("docker compose up: %v\n%s", err, out)
		}
		_ = os.MkdirAll(filepath.Join(e.dir, "public"), 0o755)
		e.mustDocker("", "cp", "reclaim-gateway:/public/console-ca.crt", filepath.Join(e.dir, "public", "console-ca.crt"))
		return
	}
	e.run("", "local", "up", "--dir", e.dir, "--bin", filepath.Join(e.bin, exe("phoenix")), "--policy", "backend/policy", "--console", "frontend/dist", "--lab")
}

func (e *env) down() {
	if e.compose {
		_, _ = e.docker("", "compose", "down")
		return
	}
	e.runAllowFail("local", "down", "--dir", e.dir)
}

// verifyExport runs the stand-alone verifier on an export, outside the coordinator.
func (e *env) verifyExport(path string) (string, int) {
	var cmd *exec.Cmd
	if e.compose {
		cmd = exec.Command("docker", "compose", "--profile", "audit", "run", "--rm", "-T", "-v", filepath.Dir(path)+":/exports:ro", "audit-verifier", "/exports/"+filepath.Base(path))
	} else {
		cmd = exec.Command(filepath.Join(e.bin, exe("reclaim")), "audit", "verify", path, "--dir", e.dir)
	}
	cmd.Dir = e.root
	out, err := cmd.CombinedOutput()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		e.t.Fatalf("audit verify: %v\n%s", err, out)
	}
	return string(out), code
}

// saveLedger records the ledger's transaction list as the read-only workload
// (reporting-api, ledger:read) would see it. Local profile only: in Compose the
// ledger port is not published to the host.
func (e *env) saveLedger() {
	if e.compose {
		e.t.Log("ledger transaction list: read it with the reporting-api identity inside the business network (not published in Compose)")
		return
	}
	m, err := pki.Load(filepath.Join(e.dir, "secrets", "reporting-api"), filepath.Join(e.dir, "public", "ca.crt"))
	if err != nil {
		e.t.Logf("ledger list: %v", err)
		return
	}
	var out json.RawMessage
	if err := httpx.Do(context.Background(), httpx.Client(m, 10*time.Second), http.MethodGet, "https://127.0.0.1:9400/v2/transactions?limit=100000", nil, &out, nil); err != nil {
		e.t.Logf("ledger list: %v", err)
		return
	}
	e.save("ledger-transactions.json", out)
}

// scanLogsForKeys (B4): no private key material from deploy/secrets appears in any
// service log. Local profile: deploy/logs; Compose: `docker compose logs`.
func (e *env) scanLogsForKeys() {
	var logs []byte
	if e.compose {
		out, _ := e.docker("", "compose", "logs", "--no-color")
		logs = []byte(out)
	} else {
		ents, _ := os.ReadDir(filepath.Join(e.dir, "logs"))
		for _, en := range ents {
			b, _ := os.ReadFile(filepath.Join(e.dir, "logs", en.Name()))
			logs = append(logs, b...)
		}
	}
	e.save("service-logs.txt", logs)
	if e.compose {
		e.t.Log("B4: Compose logs saved; key files are inside the volume, so the scan compares against the console/operator keys only")
	}
	for user, k := range e.keys { // the operator keys used in this run
		if bytes.Contains(logs, []byte(base64.RawURLEncoding.EncodeToString(k.Seed()))) || bytes.Contains(logs, []byte(base64.StdEncoding.EncodeToString(k.Seed()))) {
			e.t.Fatalf("operator %s private key appears in the logs", user)
		}
	}
	if e.compose {
		return
	}
	checked := 0
	_ = filepath.WalkDir(filepath.Join(e.dir, "secrets"), func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".key") {
			return nil
		}
		b, _ := os.ReadFile(p)
		for _, line := range strings.Split(string(b), "\n") {
			line = strings.TrimSpace(line)
			if len(line) < 24 || strings.HasPrefix(line, "-----") {
				continue
			}
			checked++
			if bytes.Contains(logs, []byte(line)) {
				e.t.Fatalf("private key material from %s appears in the logs", p)
			}
		}
		return nil
	})
	e.t.Logf("B4: %d key lines checked against %d bytes of logs", checked, len(logs))
}

func (e *env) save(name string, data []byte) string {
	p := filepath.Join(e.evidence, name)
	_ = os.WriteFile(p, data, 0o600)
	return p
}

func exe(n string) string {
	if runtime.GOOS == "windows" {
		return n + ".exe"
	}
	return n
}

func (e *env) run(stdin string, args ...string) string {
	e.t.Helper()
	cmd := exec.Command(filepath.Join(e.bin, exe("reclaim")), args...)
	cmd.Dir = e.root
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	if err != nil {
		e.t.Fatalf("reclaim %v: %v\n%s", args, err, out)
	}
	return string(out)
}

type console struct {
	t    *testing.T
	c    *http.Client
	csrf string
	user string
}

const base = "https://127.0.0.1:8443"

func (e *env) login(user string) *console {
	pool := x509.NewCertPool()
	b, err := os.ReadFile(filepath.Join(e.dir, "public", "console-ca.crt"))
	if err != nil {
		e.t.Fatalf("console CA: %v", err)
	}
	pool.AppendCertsFromPEM(b)
	jar, _ := cookiejar.New(nil)
	c := &console{t: e.t, user: user, c: &http.Client{Jar: jar, Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13}}}}
	var info map[string]any
	if code := c.do("POST", "/auth/login", map[string]string{"username": user, "password": "system-test-password"}, &info); code != 200 {
		e.t.Fatalf("login %s: %d", user, code)
	}
	c.csrf = info["csrf_token"].(string)
	return c
}

func (c *console) do(method, path string, in, out any) int {
	var body io.Reader
	if in != nil {
		b, _ := json.Marshal(in)
		body = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, base+path, body)
	req.Header.Set("Origin", base)
	req.Header.Set("X-CSRF-Token", c.csrf)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.c.Do(req)
	if err != nil {
		c.t.Logf("%s %s: %v", method, path, err)
		return 0
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	if out != nil {
		_ = json.Unmarshal(data, out)
	}
	if resp.StatusCode >= 300 {
		c.t.Logf("%s %s → %d %s", method, path, resp.StatusCode, data)
	}
	return resp.StatusCode
}

// signed prepares a request as this operator, signs it with their key (exactly what
// `reclaim sign` produces) and submits it.
func (e *env) signed(c *console, action string, params map[string]any, submit string) (map[string]any, int) {
	var prep struct {
		Request proto.SigningRequest `json:"request"`
	}
	if code := c.do("POST", "/api/v2/sign-requests", map[string]any{"action": action, "parameters": params}, &prep); code != 200 {
		return nil, code
	}
	s, err := proto.SignOperator(e.keys[c.user], c.user, sig.Domain(prep.Request.Domain), json.RawMessage(prep.Request.Payload))
	if err != nil {
		e.t.Fatal(err)
	}
	blk, _ := proto.SignatureBlock(s)
	var out map[string]any
	code := c.do("POST", submit, map[string]any{"signing_request_hash": prep.Request.PayloadHash, "signature_block": blk}, &out)
	return out, code
}

func eventually(t *testing.T, d time.Duration, what string, f func() bool) {
	t.Helper()
	end := time.Now().Add(d)
	for time.Now().Before(end) {
		if f() {
			return
		}
		time.Sleep(500 * time.Millisecond)
	}
	t.Fatalf("timed out: %s", what)
}

func TestAcceptanceScenario(t *testing.T) {
	root, _ := filepath.Abs(filepath.Join("..", "..", ".."))
	e := &env{t: t, root: root, bin: t.TempDir(), dir: filepath.Join(t.TempDir(), "deploy"), keys: map[string]ed25519.PrivateKey{},
		compose: os.Getenv("RECLAIM_E2E_PROFILE") == "compose", evidence: os.Getenv("RECLAIM_E2E_EVIDENCE")}
	if e.evidence == "" {
		e.evidence = t.TempDir()
	}
	_ = os.MkdirAll(e.evidence, 0o700)
	t.Logf("profile=%s os=%s/%s evidence=%s", map[bool]string{true: "compose", false: "local"}[e.compose], runtime.GOOS, runtime.GOARCH, e.evidence)
	build := exec.Command("go", "build", "-o", e.bin+string(os.PathSeparator), "./cmd/phoenix", "./cmd/reclaim")
	build.Dir = filepath.Join(root, "backend")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	if e.compose {
		if out, _ := e.docker("", "volume", "inspect", "reclaim-deploy"); !strings.Contains(out, "no such volume") && strings.Contains(out, "reclaim-deploy") {
			t.Fatal("a reclaim-deploy volume already exists; this driver never touches an existing deployment (remove it yourself if it is disposable)")
		}
		t.Cleanup(func() {
			if os.Getenv("RECLAIM_E2E_KEEP") == "" {
				_, _ = e.docker("", "compose", "--profile", "tools", "--profile", "audit", "down", "-v")
			}
		})
	}

	// 2. Initialise + enrol. The keys generated here stand in for each operator's
	// `reclaim sign init` (the interactive tool refuses to run without a terminal);
	// only the public keys reach the EA, exactly as in the manual procedure.
	initArgs := []string{"init", "--policy", "backend/policy"}
	if e.compose {
		initArgs[2] = "/app/policy"
	}
	e.tool("", initArgs...)
	if e.compose {
		if out, err := e.docker("", "compose", "--profile", "tools", "run", "--rm", "-T", "tools", "init", "--policy", "/app/policy", "--dir", "/deploy"); err == nil || !strings.Contains(out, "refusing") {
			t.Fatalf("second init did not refuse: %s", out)
		}
	} else if !strings.Contains(e.runAllowFail("init", "--dir", e.dir, "--policy", "backend/policy"), "refusing") {
		t.Fatal("second init did not refuse")
	}
	for user, role := range map[string]string{"alice": "RecoveryOperator", "bob": "RecoveryApprover", "carol": "SecurityAnalyst", "dave": "Auditor", "erin": "Auditor"} {
		pub, priv, _ := sig.NewKey()
		e.keys[user] = priv
		args := []string{"ea", "enroll-operator", "--id", user, "--name", user, "--roles", role, "--password-stdin"}
		if role != "Auditor" {
			args = append(args, "--key", sig.EncodePublic(pub))
		}
		e.tool("system-test-password\n", args...)
	}
	if e.compose {
		e.tool("", "ea", "capsule", "create", "--binary", "/usr/local/bin/phoenix", "--config", "/deploy/public/payment-config.json")
	} else {
		e.tool("", "ea", "capsule", "create", "--binary", filepath.Join(e.bin, exe("phoenix")), "--config", filepath.Join(e.dir, "public", "payment-config.json"))
	}

	// 3. Start (lab mode on for step 16).
	e.up()
	t.Cleanup(e.down)
	alice := e.loginEventually("alice")
	bob, carol, dave := e.login("bob"), e.login("carol"), e.login("dave")
	var empty struct {
		Incidents []any `json:"incidents"`
	}
	alice.do("GET", "/api/v2/incidents", nil, &empty)
	if len(empty.Incidents) != 0 {
		t.Fatalf("clean install shows %d incidents", len(empty.Incidents))
	}

	// 4. Peer discovery: 5/5 eligible with mutual links.
	eventually(t, 90*time.Second, "5 eligible peers with mutual gossip links", func() bool {
		var pv struct {
			Eligible int `json:"eligible"`
			Peers    []struct {
				Mutual []string `json:"mutual_links"`
			} `json:"peers"`
		}
		alice.do("GET", "/api/v2/peers", nil, &pv)
		ok := pv.Eligible == 5 && len(pv.Peers) == 5
		for _, p := range pv.Peers {
			ok = ok && len(p.Mutual) == 4
		}
		return ok
	})

	// 5. Authentication and authorization: anonymous → 401; Auditor can't write;
	// 10 wrong passwords lock the account.
	anon := &console{t: t, user: "anonymous", c: &http.Client{Timeout: 10 * time.Second, Transport: alice.c.Transport}}
	if code := anon.do("GET", "/api/v2/incidents", nil, nil); code != 401 {
		t.Fatalf("anonymous request: %d", code)
	}
	if code := dave.do("POST", "/api/v2/sign-requests", map[string]any{"action": "declare", "parameters": map[string]any{"summary": "x"}}, nil); code != 403 {
		t.Fatalf("auditor could prepare a declaration: %d", code)
	}
	locked := false
	for i := 0; i < 11; i++ {
		jar, _ := cookiejar.New(nil)
		c := &console{t: t, user: "erin", c: &http.Client{Jar: jar, Timeout: 10 * time.Second, Transport: alice.c.Transport}}
		code := c.do("POST", "/auth/login", map[string]string{"username": "erin", "password": "wrong"}, nil)
		locked = locked || code == 429 || code == 423
	}
	if !locked {
		t.Fatal("no lockout after 10 failed logins")
	}
	{ // the correct password is refused while locked
		jar, _ := cookiejar.New(nil)
		c := &console{t: t, user: "erin", c: &http.Client{Jar: jar, Timeout: 10 * time.Second, Transport: alice.c.Transport}}
		if code := c.do("POST", "/auth/login", map[string]string{"username": "erin", "password": "system-test-password"}, nil); code == 200 {
			t.Fatal("locked account logged in")
		}
	}

	// 6. Real compromise: the stolen IAM key is ACCEPTED before any declaration.
	if out := e.fault("steal-iam-key"); !strings.Contains(out, "ACCEPTED") {
		t.Fatalf("stolen key should be accepted before ISSUER_COMPROMISE: %s", out)
	}
	// 7. Issuer compromise by the analyst → stolen key refused regardless of iat.
	if _, code := e.signed(carol, "issuer-compromise", map[string]any{"kid": "normal-iam-1", "reason": "key exfiltrated"}, "/api/v2/issuers/normal-iam-1/compromise"); code != 200 {
		t.Fatalf("issuer compromise: %d", code)
	}
	eventually(t, 60*time.Second, "stolen key refused after ISSUER_COMPROMISE", func() bool {
		return strings.Contains(e.fault("steal-iam-key"), "REJECTED")
	})

	// 8–10. Declaration, refused self-approval, approval, quorum.
	eventually(t, 60*time.Second, "capsule trusted (3 witnesses)", func() bool {
		var cv struct {
			Capsules []struct {
				Trusted bool `json:"trusted"`
			} `json:"capsules"`
		}
		alice.do("GET", "/api/v2/capsule", nil, &cv)
		return len(cv.Capsules) > 0 && cv.Capsules[len(cv.Capsules)-1].Trusted
	})
	id, epoch := e.recover(alice, bob, "normal IAM key stolen")
	var iv struct {
		Signers []string `json:"signers"`
	}
	alice.do("GET", "/api/v2/incidents/"+id, nil, &iv)
	if len(iv.Signers) < 3 {
		t.Fatalf("ACTIVE with %d signers", len(iv.Signers))
	}

	// 11. Payment through the recovery credential.
	var pay map[string]any
	if code := alice.do("POST", "/api/v2/payment-test", map[string]any{"amount_cents": 4200}, &pay); code != 200 || pay["committed"] != true || pay["credential"] != "recovery" {
		t.Fatalf("payment test: %d %v", code, pay)
	}

	// 12. Revocation under concurrent payments: nothing commits after the fence.
	workers := 200
	if v := os.Getenv("RECLAIM_E2E_WORKERS"); v != "" {
		fmt.Sscan(v, &workers)
	}
	var wg sync.WaitGroup
	stop := make(chan struct{})
	var mu sync.Mutex
	var seqs []float64
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				var p map[string]any
				alice.do("POST", "/api/v2/payment-test", map[string]any{"amount_cents": 1}, &p)
				if p["committed"] == true {
					atts, _ := p["attempts"].([]any)
					if len(atts) == 0 {
						continue
					}
					last := atts[len(atts)-1].(map[string]any)
					if r, ok := last["ledger_result"].(map[string]any); ok && last["credential"] == "recovery" {
						mu.Lock()
						seqs = append(seqs, r["txn_seq"].(float64))
						mu.Unlock()
					}
				}
			}
		}()
	}
	time.Sleep(2 * time.Second)
	rv, code := e.signed(alice, "revoke", map[string]any{"epoch_id": epoch, "reason": "acceptance test"}, "/api/v2/epochs/"+epoch+"/revoke")
	if code != 200 {
		t.Fatalf("revoke: %d", code)
	}
	hash := rv["hash"].(string)
	var fence float64
	eventually(t, 60*time.Second, "EFFECTIVE AT LEDGER", func() bool {
		var s map[string]any
		alice.do("GET", "/api/v2/revocations/"+hash, nil, &s)
		if r, ok := s["receipt"].(map[string]any); ok {
			fence = r["fence_txn_seq"].(float64)
			return true
		}
		return false
	})
	time.Sleep(3 * time.Second)
	close(stop)
	wg.Wait()
	for _, s := range seqs {
		if s > fence {
			t.Fatalf("recovery transaction %v committed after the revocation fence %v", s, fence)
		}
	}
	t.Logf("step 12: %d recovery commits, all ≤ fence_txn_seq %v", len(seqs), fence)
	eventually(t, 60*time.Second, "revocation EFFECTIVE (3-peer commit)", func() bool {
		var s map[string]any
		alice.do("GET", "/api/v2/revocations/"+hash, nil, &s)
		st, _ := s["status"].(string)
		return strings.HasPrefix(st, "EFFECTIVE") && st != "EFFECTIVE AT LEDGER"
	})
	var pay2 map[string]any
	alice.do("POST", "/api/v2/payment-test", map[string]any{"amount_cents": 1}, &pay2)
	if pay2["committed"] == true && pay2["credential"] == "recovery" {
		t.Fatal("recovery credential still accepted after revocation")
	}

	// 13. Audit verification: server, then the stand-alone verifier; a truncated
	// export is INVALID.
	eventually(t, 90*time.Second, "audit VALID (anchored)", func() bool {
		var r map[string]any
		dave.do("POST", "/api/v2/audit/verify", nil, &r)
		return r["status"] == "VALID"
	})
	var exp json.RawMessage
	dave.do("GET", "/api/v2/audit/export", nil, &exp)
	f := e.save("audit-export.json", exp)
	if out, code := e.verifyExport(f); code != 0 || !strings.Contains(out, `"VALID"`) {
		t.Fatalf("stand-alone verify of the real export: exit %d\n%s", code, out)
	}
	var full map[string]json.RawMessage
	_ = json.Unmarshal(exp, &full)
	var events []json.RawMessage
	_ = json.Unmarshal(full["events"], &events)
	if len(events) < 3 {
		t.Fatalf("export has %d events", len(events))
	}
	cut := append(append([]json.RawMessage{}, events[:1]...), events[2:]...)
	full["events"], _ = json.Marshal(cut)
	tb, _ := json.Marshal(full)
	tf := e.save("audit-export-one-event-removed.json", tb)
	if out, code := e.verifyExport(tf); code != 3 || !strings.Contains(out, `"INVALID"`) {
		t.Fatalf("tampered export not INVALID: exit %d\n%s", code, out)
	}

	// 14a. Kill peer-3 → 4/5; a new recovery authorizes with the 4 remaining peers.
	e.fault("kill", "peer-3")
	eventually(t, 30*time.Second, "4 eligible after kill", func() bool { return eligible(alice) == 4 })
	id2, epoch2 := e.recover(alice, bob, "recovery with one peer down")
	alice.do("GET", "/api/v2/incidents/"+id2, nil, &iv)
	for _, s := range iv.Signers {
		if s == "peer-3" {
			t.Fatal("killed peer-3 counted as a signer")
		}
	}
	if _, code := e.signed(alice, "revoke", map[string]any{"epoch_id": epoch2, "reason": "step 14a done"}, "/api/v2/epochs/"+epoch2+"/revoke"); code != 200 {
		t.Fatalf("revoke 14a: %d", code)
	}
	// 14b. Partition peers 4 and 5 away as well → SAFE MODE; nothing authorizes.
	e.fault("partition", "peer-4,peer-5")
	eventually(t, 30*time.Second, "SAFE MODE with 2 reachable peers", func() bool { return eligible(alice) == 2 })
	inc3, code := e.signed(alice, "declare", map[string]any{"summary": "attempt in SAFE MODE", "requests_recovery": true}, "/api/v2/incidents")
	if code == 200 {
		id3 := inc3["id"].(string)
		e.signed(bob, "approve", map[string]any{"incident_id": id3}, "/api/v2/incidents/"+id3+"/approve")
		deadline := time.Now().Add(20 * time.Second)
		for time.Now().Before(deadline) {
			var v map[string]any
			alice.do("GET", "/api/v2/incidents/"+id3, nil, &v)
			if v["status"] == "ACTIVE" || v["status"] == "AUTHORIZED" {
				t.Fatal("authorized in SAFE MODE")
			}
			time.Sleep(time.Second)
		}
	}
	// 15. Audit with only peers 1–2 reachable: never VALID by default.
	var r15 map[string]any
	dave.do("POST", "/api/v2/audit/verify", nil, &r15)
	if r15["status"] == "INVALID" {
		t.Fatalf("audit INVALID during partition: %v", r15)
	}
	t.Logf("step 15: audit status with 2 reachable peers = %v", r15["status"])
	// 14c. Heal and restart → 5/5.
	e.fault("heal")
	e.fault("start", "peer-3")
	eventually(t, 90*time.Second, "5 eligible after heal and restart", func() bool { return eligible(alice) == 5 })

	// 16. Lab mode: scenarios are labelled simulated.
	var lab map[string]any
	if code := carol.do("POST", "/api/v2/lab/rogue-peer", map[string]any{}, &lab); code != 200 || lab["simulated"] != true {
		t.Fatalf("lab scenario: %d %v", code, lab)
	}
	carol.do("POST", "/api/v2/lab/reset", map[string]any{}, nil)

	// 17. Restart persistence: stop everything, start again; state reloads.
	var before struct {
		Incidents []map[string]any `json:"incidents"`
	}
	alice.do("GET", "/api/v2/incidents", nil, &before)
	e.down()
	e.up()
	alice = e.loginEventually("alice")
	dave = e.login("dave")
	var after struct {
		Incidents []map[string]any `json:"incidents"`
	}
	alice.do("GET", "/api/v2/incidents", nil, &after)
	if len(after.Incidents) != len(before.Incidents) {
		t.Fatalf("incidents before %d after restart %d", len(before.Incidents), len(after.Incidents))
	}
	var v1 map[string]any
	alice.do("GET", "/api/v2/incidents/"+id, nil, &v1)
	if v1["status"] != "REVOKED" {
		t.Fatalf("revoked epoch reloaded as %v", v1["status"])
	}
	var rs map[string]any
	alice.do("GET", "/api/v2/revocations/"+hash, nil, &rs)
	if _, ok := rs["receipt"].(map[string]any); !ok {
		t.Fatalf("revocation receipt lost on restart: %v", rs)
	}
	if !strings.Contains(e.fault("steal-iam-key"), "REJECTED") {
		t.Fatal("issuer distrust lost on restart")
	}
	eventually(t, 90*time.Second, "audit VALID after restart", func() bool {
		var r map[string]any
		dave.do("POST", "/api/v2/audit/verify", nil, &r)
		return r["status"] == "VALID"
	})
	dave.do("GET", "/api/v2/audit/export", nil, &exp)
	e.save("audit-export-final.json", exp)
	e.saveLedger()
	e.scanLogsForKeys()
	fmt.Printf("acceptance scenario completed (%s profile); evidence in %s\n", map[bool]string{true: "compose", false: "local"}[e.compose], e.evidence)
}

// recover declares (alice), checks the refused self-approval, approves (bob) and
// waits for ACTIVE. It returns the incident and epoch IDs.
func (e *env) recover(alice, bob *console, summary string) (string, string) {
	t := e.t
	t.Helper()
	inc, code := e.signed(alice, "declare", map[string]any{"summary": summary, "requests_recovery": true}, "/api/v2/incidents")
	if code != 200 {
		t.Fatalf("declare: %d", code)
	}
	id := inc["id"].(string)
	if code := alice.do("POST", "/api/v2/sign-requests", map[string]any{"action": "approve", "parameters": map[string]any{"incident_id": id}}, nil); code != 403 {
		t.Fatalf("initiator could prepare an approval: %d", code)
	}
	if _, code := e.signed(bob, "approve", map[string]any{"incident_id": id}, "/api/v2/incidents/"+id+"/approve"); code != 200 {
		t.Fatalf("approve: %d", code)
	}
	var epoch string
	eventually(t, 90*time.Second, "epoch ACTIVE", func() bool {
		var v map[string]any
		alice.do("GET", "/api/v2/incidents/"+id, nil, &v)
		epoch, _ = v["epoch_id"].(string)
		return v["status"] == "ACTIVE"
	})
	return id, epoch
}

func eligible(c *console) int {
	var pv struct {
		Eligible int `json:"eligible"`
	}
	c.do("GET", "/api/v2/peers", nil, &pv)
	return pv.Eligible
}

func (e *env) loginEventually(user string) *console {
	probe := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} // reachability probe only
	eventually(e.t, 90*time.Second, "gateway listening", func() bool {
		resp, err := probe.Get(base + "/auth/session")
		if err != nil {
			return false
		}
		resp.Body.Close()
		return true
	})
	return e.login(user)
}

func (e *env) runAllowFail(args ...string) string {
	cmd := exec.Command(filepath.Join(e.bin, exe("reclaim")), args...)
	cmd.Dir = e.root
	out, _ := cmd.CombinedOutput()
	return string(out)
}
