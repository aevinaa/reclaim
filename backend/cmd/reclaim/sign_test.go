package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"go/parser"
	"go/token"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/phoenixmesh/phoenixmesh/internal/ea"
	"github.com/phoenixmesh/phoenixmesh/internal/proto"
	"github.com/phoenixmesh/phoenixmesh/internal/sig"
	"github.com/phoenixmesh/phoenixmesh/internal/testenv"
)

const pass = "correct horse battery staple"

func keyFor(t *testing.T, e *testenv.Env, id string) keyFile {
	t.Helper()
	priv := e.OpKeys[id]
	kf, err := encryptSeed(priv.Seed(), pass, id, priv.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	return kf
}

func blockOf(t *testing.T, d sig.Domain, payload any) string {
	t.Helper()
	r, err := proto.NewSigningRequest(d, payload)
	if err != nil {
		t.Fatal(err)
	}
	b, err := r.Block()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func answer(s string) func() (string, error) { return func() (string, error) { return s + "\n", nil } }

func declaration(e *testenv.Env, now time.Time) proto.Declaration {
	return e.Declare(&testing.T{}, now).Payload
}

// E1: the key file holds only ciphertext; the passphrase is needed to use it.
func TestE1_EncryptedOperatorKey(t *testing.T) {
	e := testenv.New(t)
	kf := keyFor(t, e, "alice")
	if kf.KDF != "PBKDF2-SHA256" || kf.Iterations != 600_000 {
		t.Fatalf("kdf %s/%d", kf.KDF, kf.Iterations)
	}
	raw, _ := json.Marshal(kf)
	seed := e.OpKeys["alice"].Seed()
	for _, enc := range []string{base64.RawURLEncoding.EncodeToString(seed), base64.StdEncoding.EncodeToString(seed), string(seed)} {
		if bytes.Contains(raw, []byte(enc)) {
			t.Fatal("seed visible in the key file")
		}
	}
	if _, err := decryptKey(kf, "wrong"); err == nil {
		t.Fatal("wrong passphrase accepted")
	}
	got, err := decryptKey(kf, pass)
	if err != nil || !got.Equal(e.OpKeys["alice"]) {
		t.Fatalf("decrypt: %v", err)
	}
	other := keyFor(t, e, "alice")
	if other.Salt == kf.Salt || other.Nonce == kf.Nonce {
		t.Fatal("salt or nonce reused")
	}
	kf.OperatorID = "bob" // bound as associated data
	if _, err := decryptKey(kf, pass); err == nil {
		t.Fatal("key file re-labelled to another operator still decrypts")
	}
}

// E2: the signer path imports no networking package.
func TestE2_NoNetworkInSigner(t *testing.T) {
	for _, f := range []string{"sign.go", "echo_unix.go", "echo_windows.go"} {
		pf, err := parser.ParseFile(token.NewFileSet(), f, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, im := range pf.Imports {
			p, _ := strconv.Unquote(im.Path.Value)
			if p == "net" || strings.HasPrefix(p, "net/") || strings.Contains(p, "httpx") || strings.Contains(p, "libp2p") {
				t.Fatalf("%s imports %s", f, p)
			}
		}
	}
	// The imported internal packages must not pull networking either.
	for _, dir := range []string{"../../internal/canon", "../../internal/proto", "../../internal/sig", "../../internal/verify", "../../internal/ea"} {
		ents, _ := os.ReadDir(dir)
		for _, en := range ents {
			if !strings.HasSuffix(en.Name(), ".go") || strings.HasSuffix(en.Name(), "_test.go") {
				continue
			}
			pf, err := parser.ParseFile(token.NewFileSet(), dir+"/"+en.Name(), nil, parser.ImportsOnly)
			if err != nil {
				t.Fatal(err)
			}
			for _, im := range pf.Imports {
				p, _ := strconv.Unquote(im.Path.Value)
				if p == "net" || p == "net/http" || strings.HasPrefix(p, "net/http/") || strings.Contains(p, "libp2p") {
					t.Fatalf("%s/%s imports %s", dir, en.Name(), p)
				}
			}
		}
	}
}

// E3: the tool re-canonicalises and recomputes the hash itself.
func TestE3_RecomputesHash(t *testing.T) {
	e := testenv.New(t)
	d := declaration(e, e.Now)
	r, _ := proto.NewSigningRequest(sig.OpDeclaration, d)
	r.PayloadHash = strings.Repeat("0", 64)
	b, _ := r.Block()
	if _, err := decodeRequest(b); err == nil || !strings.Contains(err.Error(), "hash") {
		t.Fatalf("forged hash: %v", err)
	}
	r, _ = proto.NewSigningRequest(sig.OpDeclaration, d)
	r.Payload = json.RawMessage(`{"summary":"x",  "incident_id":"y"}`) // not canonical
	b, _ = r.Block()
	if _, err := decodeRequest(b); err == nil {
		t.Fatal("non-canonical payload accepted")
	}
	r, _ = proto.NewSigningRequest(sig.OpDeclaration, d)
	b, _ = r.Block()
	if _, err := decodeRequest(b); err != nil {
		t.Fatal(err)
	}
}

// E4: every refusal case.
func TestE4_Refusals(t *testing.T) {
	e := testenv.New(t)
	now := e.Now
	alice, bob := keyFor(t, e, "alice"), keyFor(t, e, "bob")
	d := declaration(e, now)
	sign := func(kf keyFile, block, confirm string) error {
		_, err := runSign(kf, block, e.Bundle, now, &bytes.Buffer{}, answer(confirm), func() (string, error) { return pass, nil })
		return err
	}
	type tc struct {
		kf      keyFile
		block   string
		confirm string
	}
	cases := map[string]tc{}
	// unknown domain
	cases["unknown domain"] = tc{alice, blockOf(t, sig.PeerEpochVote, d), d.IncidentID}
	// missing fields
	m := d
	m.IncidentID = ""
	cases["missing fields"] = tc{alice, blockOf(t, sig.OpDeclaration, m), ""}
	// expired
	x := declaration(e, now.Add(-20*time.Minute))
	cases["expired"] = tc{alice, blockOf(t, sig.OpDeclaration, x), x.IncidentID}
	// approval lifetime > 10 min
	sd := e.Declare(t, now)
	ap := e.Approve(t, sd, "bob", now, "EP-1").Payload
	ap.ExpiresAt = proto.FormatTime(now.Add(11 * time.Minute))
	cases["lifetime > 10 min"] = tc{bob, blockOf(t, sig.OpApproval, ap), ap.IncidentID}
	// scope outside trust config: permission not in the capsule
	o := d
	o.Scope = &proto.Scope{Workloads: []string{"payment-api"}, Resources: []string{"ledger"}, Permissions: []string{"ledger:admin"}}
	cases["scope outside capsule"] = tc{alice, blockOf(t, sig.OpDeclaration, o), o.IncidentID}
	// TTL above the trust config
	tt := d
	tt.MaxCredentialTTLSec = 3600
	cases["ttl above trust config"] = tc{alice, blockOf(t, sig.OpDeclaration, tt), tt.IncidentID}
	// self-approval: alice approving her own declaration
	self := e.Approve(t, sd, "bob", now, "EP-1").Payload
	self.Approver = "alice"
	cases["self-approval"] = tc{alice, blockOf(t, sig.OpApproval, self), self.IncidentID}
	// signing as someone else
	cases["wrong signer"] = tc{bob, blockOf(t, sig.OpDeclaration, d), d.IncidentID}
	// wrong typed incident ID
	cases["wrong confirmation"] = tc{alice, blockOf(t, sig.OpDeclaration, d), "INC-WRONG"}
	for name, c := range cases {
		if err := sign(c.kf, c.block, c.confirm); err == nil {
			t.Errorf("%s: signed", name)
		}
	}
	// the valid request signs
	if err := sign(alice, blockOf(t, sig.OpDeclaration, d), d.IncidentID); err != nil {
		t.Fatalf("valid declaration refused: %v", err)
	}
	// non-interactive use is refused before anything else
	if err := signInteractive(t.TempDir(), "", ""); err == nil || !strings.Contains(err.Error(), "interactive") {
		t.Fatalf("non-interactive: %v", err)
	}
}

// E5: every field is shown, times in local time and UTC.
func TestE5_ShowsEveryField(t *testing.T) {
	e := testenv.New(t)
	d := declaration(e, e.Now)
	var out bytes.Buffer
	if _, err := runSign(keyFor(t, e, "alice"), blockOf(t, sig.OpDeclaration, d), e.Bundle, e.Now, &out, answer(d.IncidentID), func() (string, error) { return pass, nil }); err != nil {
		t.Fatal(err)
	}
	s := out.String()
	r, _ := proto.NewSigningRequest(sig.OpDeclaration, d)
	for _, want := range []string{"Action:      DECLARE", "Domain:      " + string(sig.OpDeclaration), d.IncidentID, d.IncidentType, d.Summary, "Recovery:    true",
		"Capsule:", "payment-api", "ledger", "ledger:write", "Credential TTL: 120 s", "Epoch lifetime: 600 s", "UTC", "Created:", "Expires:",
		"Signer:      alice (key " + sig.Fingerprint(e.OpKeys["alice"].Public().(ed25519.PublicKey)) + ")", r.PayloadHash, "SHORT CODE:  " + r.ShortCode, "Type \"" + d.IncidentID + "\""} {
		if !strings.Contains(s, want) {
			t.Errorf("output lacks %q\n%s", want, s)
		}
	}
	local := e.Now.Local().Format("2006-01-02 15:04:05 MST")
	if !strings.Contains(s, local) {
		t.Errorf("local time %q not shown", local)
	}
}

// E6: the output contains only the five fields.
func TestE6_OutputFields(t *testing.T) {
	e := testenv.New(t)
	d := declaration(e, e.Now)
	blk, err := runSign(keyFor(t, e, "alice"), blockOf(t, sig.OpDeclaration, d), e.Bundle, e.Now, &bytes.Buffer{}, answer(d.IncidentID), func() (string, error) { return pass, nil })
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(blk, proto.SignaturePrefix))
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"domain": true, "payload_hash": true, "operator_id": true, "key_fingerprint": true, "signature": true}
	if len(m) != len(want) {
		t.Fatalf("fields: %v", m)
	}
	for k := range m {
		if !want[k] {
			t.Fatalf("unexpected field %q", k)
		}
	}
	os2, _ := proto.ParseSignatureBlock(blk)
	if err := proto.VerifyOperator(e.OpKeys["alice"].Public().(ed25519.PublicKey), sig.OpDeclaration, d, os2); err != nil {
		t.Fatal(err)
	}
	// E7 (component level): the same signature is not valid for another domain.
	if proto.VerifyOperator(e.OpKeys["alice"].Public().(ed25519.PublicKey), sig.OpEpochRevocation, d, os2) == nil {
		t.Fatal("signature accepted in another domain")
	}
	_ = ea.PBKDF2Iter
}
