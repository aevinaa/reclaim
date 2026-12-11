package main

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"time"

	"github.com/phoenixmesh/phoenixmesh/internal/canon"
	"github.com/phoenixmesh/phoenixmesh/internal/ea"
	"github.com/phoenixmesh/phoenixmesh/internal/proto"
	"github.com/phoenixmesh/phoenixmesh/internal/sig"
	"github.com/phoenixmesh/phoenixmesh/internal/verify"
)

// keyFile is ~/.reclaim/operator.key (§5.1): the Ed25519 seed encrypted under the passphrase.
type keyFile struct {
	OperatorID string `json:"operator_id"`
	PublicKey  string `json:"public_key"`
	KDF        string `json:"kdf"`
	Iterations int    `json:"iterations"`
	Salt       string `json:"salt"`
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
}

func defaultHome() string {
	h, err := os.UserHomeDir()
	if err != nil {
		return ".reclaim"
	}
	return filepath.Join(h, ".reclaim")
}

func readSecret(prompt string) (string, error) {
	if !isTerminal(os.Stdin) {
		return "", errors.New("refusing: an interactive terminal is required (no non-interactive or piped confirmation)")
	}
	fmt.Fprint(os.Stderr, prompt)
	restore := echoOff()
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	restore()
	fmt.Fprintln(os.Stderr)
	return strings.TrimRight(line, "\r\n"), err
}

func deriveKey(pass string, salt []byte, iter int) ([]byte, error) {
	return pbkdf2.Key(sha256.New, pass, salt, iter, 32)
}

func encryptSeed(seed []byte, pass string, id string, pub ed25519.PublicKey) (keyFile, error) {
	salt := make([]byte, 16)
	nonce := make([]byte, 12)
	if _, err := rand.Read(salt); err != nil {
		return keyFile{}, err
	}
	if _, err := rand.Read(nonce); err != nil {
		return keyFile{}, err
	}
	k, err := deriveKey(pass, salt, ea.PBKDF2Iter)
	if err != nil {
		return keyFile{}, err
	}
	block, _ := aes.NewCipher(k)
	gcm, _ := cipher.NewGCM(block)
	ad := []byte("reclaim-operator-key|" + id)
	ct := gcm.Seal(nil, nonce, seed, ad)
	e := base64.RawURLEncoding.EncodeToString
	return keyFile{OperatorID: id, PublicKey: sig.EncodePublic(pub), KDF: "PBKDF2-SHA256", Iterations: ea.PBKDF2Iter, Salt: e(salt), Nonce: e(nonce), Ciphertext: e(ct)}, nil
}

func decryptKey(kf keyFile, pass string) (ed25519.PrivateKey, error) {
	d := base64.RawURLEncoding.DecodeString
	salt, e1 := d(kf.Salt)
	nonce, e2 := d(kf.Nonce)
	ct, e3 := d(kf.Ciphertext)
	if e1 != nil || e2 != nil || e3 != nil || kf.Iterations < 100_000 {
		return nil, errors.New("key file is damaged")
	}
	k, err := deriveKey(pass, salt, kf.Iterations)
	if err != nil {
		return nil, err
	}
	block, _ := aes.NewCipher(k)
	gcm, _ := cipher.NewGCM(block)
	seed, err := gcm.Open(nil, nonce, ct, []byte("reclaim-operator-key|"+kf.OperatorID))
	if err != nil {
		return nil, errors.New("wrong passphrase")
	}
	priv := ed25519.NewKeyFromSeed(seed)
	clear(seed)
	if sig.EncodePublic(priv.Public().(ed25519.PublicKey)) != kf.PublicKey {
		return nil, errors.New("key file public key mismatch")
	}
	return priv, nil
}

func loadKeyFile(home string) (keyFile, error) {
	path := filepath.Join(home, "operator.key")
	if err := sig.CheckPrivatePermissions(path); err != nil {
		return keyFile{}, err
	}
	var kf keyFile
	b, err := os.ReadFile(path)
	if err != nil {
		return kf, fmt.Errorf("no operator key (run 'reclaim sign init'): %w", err)
	}
	return kf, json.Unmarshal(b, &kf)
}

func newOperatorKey(home, id string, rotate bool) error {
	path := filepath.Join(home, "operator.key")
	if _, err := os.Stat(path); err == nil {
		if !rotate {
			return fmt.Errorf("%s exists (use 'reclaim sign rotate')", path)
		}
		old := path + ".old-" + time.Now().UTC().Format("20060102T150405")
		if err := os.Rename(path, old); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "previous key kept at %s; the EA holder must re-enrol you with the new key\n", old)
	}
	p1, err := readSecret("New passphrase (min 12 characters): ")
	if err != nil {
		return err
	}
	if len(p1) < 12 {
		return errors.New("passphrase too short")
	}
	p2, err := readSecret("Repeat passphrase: ")
	if err != nil {
		return err
	}
	if p1 != p2 {
		return errors.New("passphrases differ")
	}
	pub, priv, err := sig.NewKey()
	if err != nil {
		return err
	}
	kf, err := encryptSeed(priv.Seed(), p1, id, pub)
	clear(priv)
	if err != nil {
		return err
	}
	b, _ := json.MarshalIndent(kf, "", "  ")
	if err := sig.WriteSecretFile(path, b); err != nil {
		return err
	}
	fmt.Printf("operator %s\npublic key:  %s\nfingerprint: %s\nGive the public key (never the key file) to the EA holder for enrolment.\n", id, kf.PublicKey, sig.Fingerprint(pub))
	return nil
}

func cmdSign(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: reclaim sign init|sign|pubkey|rotate|version")
	}
	fs := flag.NewFlagSet("sign "+args[0], flag.ExitOnError)
	home := fs.String("home", defaultHome(), "directory holding operator.key")
	switch args[0] {
	case "init", "rotate":
		id := fs.String("id", "", "your operator id")
		_ = fs.Parse(args[1:])
		if args[0] == "rotate" && *id == "" {
			if kf, err := loadKeyFile(*home); err == nil {
				*id = kf.OperatorID
			}
		}
		if *id == "" {
			return errors.New("--id is required")
		}
		if err := os.MkdirAll(*home, 0o700); err != nil {
			return err
		}
		return newOperatorKey(*home, *id, args[0] == "rotate")
	case "pubkey":
		_ = fs.Parse(args[1:])
		kf, err := loadKeyFile(*home)
		if err != nil {
			return err
		}
		pub, _ := sig.DecodePublic(kf.PublicKey)
		fmt.Printf("operator %s\npublic key:  %s\nfingerprint: %s\n", kf.OperatorID, kf.PublicKey, sig.Fingerprint(pub))
		return nil
	case "version":
		bi, _ := debug.ReadBuildInfo()
		fmt.Println("reclaim", Version)
		if bi != nil {
			fmt.Println("go", bi.GoVersion)
			for _, s := range bi.Settings {
				if strings.HasPrefix(s.Key, "vcs.") {
					fmt.Println(s.Key, s.Value)
				}
			}
		}
		fmt.Println("NOTE: this output is informational only. Verify the binary with SHA256SUMS and its signature (see docs/OPERATOR_GUIDE.md).")
		return nil
	case "sign":
		file := fs.String("file", "", "file containing the RECLAIM-SIGN-REQUEST-v2 block (default: paste it)")
		pub := fs.String("public", "", "directory with your copy of the EA-signed public documents (ea.pub, trust.json, capsules.json, operators.json)")
		_ = fs.Parse(args[1:])
		return signInteractive(*home, *file, *pub)
	}
	return fmt.Errorf("unknown sign command %q", args[0])
}

func strictDecode(raw []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return err
	}
	if d.More() {
		return errors.New("trailing data")
	}
	return nil
}

type shown struct {
	action, incident, epoch, confirmWord, actor, created, expires string
	lines                                                         []string
	maxLife                                                       time.Duration
}

func when(s string) string {
	t, err := proto.ParseTime(s)
	if err != nil {
		return s + " (INVALID)"
	}
	return t.Local().Format("2006-01-02 15:04:05 MST") + "  /  " + t.UTC().Format("15:04:05 UTC")
}

func capsuleFP(h string) string {
	if len(h) < 16 {
		return h
	}
	words := []string{"amber", "basalt", "cedar", "delta", "ember", "fjord", "garnet", "harbor", "indigo", "juniper", "kestrel", "lumen", "meadow", "nimbus", "onyx", "pylon"}
	w := []string{}
	for i := 0; i < 4; i++ {
		w = append(w, words[int(h[i]%16)])
	}
	return h[:8] + "…" + h[len(h)-8:] + "  (" + strings.Join(w, "-") + ")"
}

// describe independently decodes the payload and checks domain-specific rules (§6.5 step 4).
func describe(req proto.SigningRequest, me string, b *ea.Bundle, now time.Time) (shown, error) {
	var s shown
	switch sig.Domain(req.Domain) {
	case sig.OpDeclaration:
		var d proto.Declaration
		if err := strictDecode(req.Payload, &d); err != nil {
			return s, err
		}
		if d.IncidentID == "" || d.Initiator == "" {
			return s, errors.New("declaration is missing required fields")
		}
		s = shown{action: "DECLARE", incident: d.IncidentID, confirmWord: d.IncidentID, actor: d.Initiator, created: d.CreatedAt, expires: d.ExpiresAt, maxLife: verify.MaxDeclarationLifetime}
		s.lines = append(s.lines, "Type:        "+d.IncidentType, "Summary:     "+d.Summary, fmt.Sprintf("Recovery:    %v", d.RequestsRecovery))
		if d.RequestsRecovery {
			if d.Scope == nil {
				return s, errors.New("recovery request without scope")
			}
			if b != nil {
				if err := scopeCheck(b, d.CapsuleHash, *d.Scope, d.MaxCredentialTTLSec, now); err != nil {
					return s, err
				}
			}
			s.lines = append(s.lines, "Capsule:     "+capsuleFP(d.CapsuleHash), "Workloads:   "+strings.Join(d.Scope.Workloads, ", "),
				"Resources:   "+strings.Join(d.Scope.Resources, ", "), "Permissions: "+strings.Join(d.Scope.Permissions, ", "),
				fmt.Sprintf("Credential TTL: %d s   Epoch lifetime: %d s", d.MaxCredentialTTLSec, d.EpochLifetimeSec))
		}
	case sig.OpApproval:
		var a proto.Approval
		if err := strictDecode(req.Payload, &a); err != nil {
			return s, err
		}
		if a.Initiator == me || a.Approver != me {
			return s, errors.New("REFUSED: you cannot approve your own declaration (R1), and the approver must be you")
		}
		s = shown{action: "APPROVE RECOVERY", incident: a.IncidentID, epoch: a.EpochID, confirmWord: a.IncidentID, actor: a.Approver, created: a.CreatedAt, expires: a.ExpiresAt, maxLife: verify.MaxRequestLifetime}
		if b != nil {
			if err := scopeCheck(b, a.CapsuleHash, a.Scope, b.Trust.MaxCredentialTTLSec, now); err != nil {
				return s, err
			}
		}
		s.lines = append(s.lines, "Initiator:   "+a.Initiator, "Capsule:     "+capsuleFP(a.CapsuleHash), "Workloads:   "+strings.Join(a.Scope.Workloads, ", "),
			"Resources:   "+strings.Join(a.Scope.Resources, ", "), "Permissions: "+strings.Join(a.Scope.Permissions, ", "), "Declaration: "+a.DeclarationHash[:16]+"…")
	case sig.OpRejection:
		var r proto.Rejection
		if err := strictDecode(req.Payload, &r); err != nil {
			return s, err
		}
		if r.Approver != me {
			return s, errors.New("REFUSED: the rejecting approver must be you")
		}
		s = shown{action: "REJECT", incident: r.IncidentID, confirmWord: r.IncidentID, actor: r.Approver, created: r.CreatedAt, expires: r.ExpiresAt, maxLife: verify.MaxRequestLifetime}
		s.lines = append(s.lines, "Reason:      "+r.Reason)
	case sig.OpEpochRevocation:
		var r proto.EpochRevocation
		if err := strictDecode(req.Payload, &r); err != nil {
			return s, err
		}
		s = shown{action: "REVOKE EPOCH", incident: r.IncidentID, epoch: r.EpochID, confirmWord: r.IncidentID, actor: r.Revoker, created: r.CreatedAt, expires: r.ExpiresAt, maxLife: verify.MaxRequestLifetime}
		s.lines = append(s.lines, "Authorization: "+r.AuthorizationHash[:16]+"…", "Reason:      "+r.Reason)
	case sig.OpIssuerCompromise:
		var c proto.IssuerCompromise
		if err := strictDecode(req.Payload, &c); err != nil {
			return s, err
		}
		s = shown{action: "DECLARE ISSUER COMPROMISE", incident: c.IncidentID, confirmWord: c.Kid, actor: c.Analyst, created: c.CreatedAt, expires: c.ExpiresAt, maxLife: verify.MaxRequestLifetime}
		s.lines = append(s.lines, "Issuer:      "+c.Issuer+"  kid "+c.Kid, "Distrust from: "+when(c.DistrustFrom), "Reason:      "+c.Reason,
			"Effect:      the ledger will reject EVERY token with this kid, regardless of its issue time")
	default:
		return s, fmt.Errorf("REFUSED: unknown signing domain %q", req.Domain)
	}
	if s.actor != me {
		return s, fmt.Errorf("REFUSED: the request names %s as the signer, but this key belongs to %s", s.actor, me)
	}
	if _, _, err := verify.Lifetime(s.created, s.expires, s.maxLife, now, verify.DefaultSkew); err != nil {
		return s, fmt.Errorf("REFUSED: %v", err)
	}
	return s, nil
}

func scopeCheck(b *ea.Bundle, capsule string, sc proto.Scope, ttl int64, now time.Time) error {
	c, ok := b.Capsule(capsule)
	if !ok {
		return errors.New("REFUSED: capsule is not in your copy of the EA-signed capsules")
	}
	if err := c.Valid(now); err != nil {
		return fmt.Errorf("REFUSED: capsule %v", err)
	}
	for _, p := range sc.Permissions {
		found := false
		for _, a := range c.AllowedActions {
			if a == p {
				found = true
			}
		}
		if !found {
			return fmt.Errorf("REFUSED: permission %s is outside the capsule", p)
		}
	}
	if ttl > b.Trust.MaxCredentialTTLSec {
		return errors.New("REFUSED: credential TTL above the trust config limit")
	}
	return nil
}

func signInteractive(home, file, public string) error {
	if !isTerminal(os.Stdin) {
		return errors.New("refusing: 'reclaim sign sign' needs an interactive terminal (there is no auto-confirm mode)")
	}
	kf, err := loadKeyFile(home)
	if err != nil {
		return err
	}
	in := bufio.NewReaderSize(os.Stdin, 1<<20) // one reader for the whole exchange
	var block string
	if file != "" {
		b, err := os.ReadFile(file)
		if err != nil {
			return err
		}
		block = string(b)
	} else {
		fmt.Fprintln(os.Stderr, "Paste the RECLAIM-SIGN-REQUEST-v2 block and press Enter:")
		line, err := in.ReadString('\n')
		if err != nil && err != io.EOF {
			return err
		}
		block = line
	}
	var b *ea.Bundle
	if public != "" {
		if b, err = ea.LoadBundle(public); err != nil {
			return fmt.Errorf("your copy of the EA documents: %w", err)
		}
	} else {
		fmt.Fprintln(os.Stderr, "WARNING: --public not given; scope is not checked against the EA-signed trust config.")
	}
	out, err := runSign(kf, block, b, time.Now(), os.Stderr,
		func() (string, error) { return in.ReadString('\n') },
		func() (string, error) { return readSecret("Passphrase: ") })
	if err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "\nSignature (paste this back into the console):")
	fmt.Println(out)
	return nil
}

// decodeRequest parses a request block and re-derives everything the tool shows
// from the payload itself (§6.5 steps 2–4): the domain must be an operator
// domain, the payload must be canonical and its hash recomputed here must equal
// the one in the block.
func decodeRequest(block string) (proto.SigningRequest, error) {
	req, err := proto.ParseRequestBlock(block)
	if err != nil {
		return req, err
	}
	if !sig.OperatorDomains[sig.Domain(req.Domain)] {
		return req, fmt.Errorf("REFUSED: %q is not an operator signing domain", req.Domain)
	}
	c, err := canon.Canonicalize(req.Payload)
	if err != nil {
		return req, fmt.Errorf("REFUSED: payload is not canonical JSON: %v", err)
	}
	h := sha256.Sum256(c)
	if !bytes.Equal(c, req.Payload) || fmt.Sprintf("%x", h[:]) != req.PayloadHash {
		return req, errors.New("REFUSED: payload hash does not match the payload this tool decoded")
	}
	return req, nil
}

// render writes the decoded request exactly as the operator sees it.
func render(w io.Writer, kf keyFile, req proto.SigningRequest, s shown) {
	fmt.Fprintf(w, "\n================ RECLAIM SIGNING REQUEST (decoded by this tool) ================\n")
	fmt.Fprintf(w, "Action:      %s\n", s.action)
	fmt.Fprintf(w, "Domain:      %s\n", req.Domain)
	fmt.Fprintf(w, "Incident:    %s\n", s.incident)
	if s.epoch != "" {
		fmt.Fprintf(w, "Epoch:       %s\n", s.epoch)
	}
	for _, l := range s.lines {
		fmt.Fprintln(w, l)
	}
	fmt.Fprintf(w, "Created:     %s\nExpires:     %s\n", when(s.created), when(s.expires))
	fp := ""
	if p, err := sig.DecodePublic(kf.PublicKey); err == nil {
		fp = sig.Fingerprint(p)
	}
	fmt.Fprintf(w, "Signer:      %s (key %s)\n", kf.OperatorID, fp)
	fmt.Fprintf(w, "Payload:     sha256 %s\n", req.PayloadHash)
	fmt.Fprintf(w, "SHORT CODE:  %s   (confirm it with the other operator by phone or chat)\n", req.ShortCode)
	fmt.Fprintf(w, "================================================================================\n")
	fmt.Fprintf(w, "Only these values are signed. If they differ from what you expect, press Ctrl+C.\n")
	fmt.Fprintf(w, "Type %q to confirm: ", s.confirmWord)
}

// runSign is the whole signing decision, independent of the terminal: decode,
// check, show, require the typed confirmation, decrypt, sign. It returns the
// signature block, which carries only {domain, payload_hash, operator_id,
// key_fingerprint, signature}.
func runSign(kf keyFile, block string, b *ea.Bundle, now time.Time, w io.Writer, confirm, passphrase func() (string, error)) (string, error) {
	req, err := decodeRequest(block)
	if err != nil {
		return "", err
	}
	s, err := describe(req, kf.OperatorID, b, now)
	if err != nil {
		return "", err
	}
	render(w, kf, req, s)
	line, err := confirm()
	if err != nil && line == "" {
		return "", err
	}
	if strings.TrimSpace(line) != s.confirmWord || s.confirmWord == "" {
		return "", errors.New("confirmation did not match; nothing was signed")
	}
	pass, err := passphrase()
	if err != nil {
		return "", err
	}
	priv, err := decryptKey(kf, pass)
	if err != nil {
		return "", err
	}
	defer clear(priv)
	os2, err := proto.SignOperator(priv, kf.OperatorID, sig.Domain(req.Domain), json.RawMessage(req.Payload))
	if err != nil {
		return "", err
	}
	if os2.PayloadHash != req.PayloadHash {
		return "", errors.New("internal: hash mismatch")
	}
	return proto.SignatureBlock(os2)
}
