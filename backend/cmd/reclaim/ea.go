package main

import (
	"bufio"
	"crypto/ed25519"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/phoenixmesh/phoenixmesh/internal/ea"
	"github.com/phoenixmesh/phoenixmesh/internal/mesh"
	"github.com/phoenixmesh/phoenixmesh/internal/policy"
	"github.com/phoenixmesh/phoenixmesh/internal/sig"
)

type eaCtx struct {
	l      layout
	key    ed25519.PrivateKey
	bundle *ea.Bundle
	args   []string // positional arguments, wherever they appeared among the flags
}

func loadEA(fs *flag.FlagSet, args []string) (*eaCtx, error) {
	dir := fs.String("dir", "deploy", "deployment directory")
	keyPath := fs.String("ea-key", "", "EA private key (default <dir>/secrets/ea/ea.key)")
	pos := parseInterspersed(fs, args)
	l := layout{*dir}
	if *keyPath == "" {
		*keyPath = l.eaKey()
	}
	key, err := sig.ReadPrivate(*keyPath)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errNoEAKey, err)
	}
	b, err := ea.LoadBundle(l.public())
	if err != nil {
		return nil, err
	}
	if !b.EAPub.Equal(key.Public()) {
		return nil, fmt.Errorf("EA key does not match %s", filepath.Join(l.public(), ea.FileEAPub))
	}
	return &eaCtx{l: l, key: key, bundle: b, args: pos}, nil
}

func (c *eaCtx) save(typ, file string, doc any) error {
	if err := writeSigned(c.l, c.key, typ, doc, file); err != nil {
		return err
	}
	fmt.Printf("signed %s (%s) — services pick it up within 5 s; older versions are refused (anti-rollback)\n", file, typ)
	return nil
}

func readPassword(prompt string, stdin bool) (string, error) {
	if stdin {
		line, err := bufio.NewReader(os.Stdin).ReadString('\n')
		return strings.TrimRight(line, "\r\n"), err
	}
	return readSecret(prompt)
}

func cmdEA(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: reclaim ea <enroll-operator|remove-operator|rotate-peer|revoke-peer|enroll-peer|trust-iam-key|capsule|pin-policy|set-release-key|show>")
	}
	sub, rest := args[0], args[1:]
	fs := flag.NewFlagSet("ea "+sub, flag.ExitOnError)
	switch sub {
	case "enroll-operator":
		id := fs.String("id", "", "operator id (login name)")
		name := fs.String("name", "", "display name")
		roles := fs.String("roles", "", "comma-separated roles: SystemAdministrator,SecurityAnalyst,RecoveryOperator,RecoveryApprover,Auditor")
		key := fs.String("key", "", "operator signing public key from 'reclaim sign init' (required for signing roles)")
		pwStdin := fs.Bool("password-stdin", false, "read the login password from stdin")
		c, err := loadEA(fs, rest)
		if err != nil {
			return err
		}
		if *id == "" || *roles == "" {
			return fmt.Errorf("--id and --roles are required")
		}
		rs := strings.Split(*roles, ",")
		signing := false
		for _, p := range ea.Permissions(rs) {
			if p == "incident:declare" || p == "recovery:approve" || p == "recovery:revoke" || p == "issuer:declare-compromise" {
				signing = true
			}
		}
		if signing && *key == "" {
			return fmt.Errorf("roles %v sign security decisions: --key from 'reclaim sign init' is required", rs)
		}
		if *key != "" {
			if _, err := sig.DecodePublic(*key); err != nil {
				return err
			}
		}
		pw, err := readPassword("Login password for "+*id+" (min 12 chars): ", *pwStdin)
		if err != nil {
			return err
		}
		v, err := ea.NewPasswordVerifier(pw)
		if err != nil {
			return err
		}
		d := c.bundle.Directory
		var ops []ea.Operator
		for _, o := range d.Operators {
			if o.ID != *id {
				ops = append(ops, o)
			}
		}
		ops = append(ops, ea.Operator{ID: *id, DisplayName: *name, Roles: rs, SigningPublicKey: *key, Password: v, Status: ea.StatusActive})
		sort.Slice(ops, func(i, j int) bool { return ops[i].ID < ops[j].ID })
		nd := ea.Directory{Version: d.Version + 1, IssuedAt: ea.NowString(), Operators: ops}
		if err := nd.Validate(); err != nil {
			return err
		}
		if *key != "" {
			pub, _ := sig.DecodePublic(*key)
			fmt.Printf("Read this fingerprint back to %s and compare it with their 'reclaim sign pubkey': %s\n", *id, sig.Fingerprint(pub))
		}
		if fp := c.bundle.Trust.ReleaseSigningKey; fp != "" {
			fmt.Printf("Release signing key fingerprint to read out for binary verification (§6.6): %s\n", fp)
		}
		return c.save("operators", ea.FileDirectory, nd)
	case "remove-operator":
		id := fs.String("id", "", "operator id")
		c, err := loadEA(fs, rest)
		if err != nil {
			return err
		}
		d := c.bundle.Directory
		found := false
		for i := range d.Operators {
			if d.Operators[i].ID == *id {
				d.Operators[i].Status = ea.StatusRevoked
				found = true
			}
		}
		if !found {
			return fmt.Errorf("no operator %s", *id)
		}
		d.Version++
		d.IssuedAt = ea.NowString()
		return c.save("operators", ea.FileDirectory, d)
	case "rotate-peer", "enroll-peer", "revoke-peer":
		reason := fs.String("reason", "", "reason (revoke-peer)")
		c, err := loadEA(fs, rest)
		if err != nil {
			return err
		}
		if len(c.args) != 1 {
			return fmt.Errorf("usage: reclaim ea %s <peer-id>", sub)
		}
		id := c.args[0]
		m := c.bundle.Manifest
		idx := -1
		for i, p := range m.Peers {
			if p.ID == id {
				idx = i
			}
		}
		if idx < 0 {
			return fmt.Errorf("no peer %s in the manifest", id)
		}
		if sub == "revoke-peer" {
			m.Peers[idx].Status, m.Peers[idx].RevokedAt, m.Peers[idx].Reason = ea.StatusRevoked, ea.NowString(), *reason
		} else {
			keyPath := filepath.Join(c.l.secrets(id), "identity.key")
			old := keyPath + ".replaced-" + time.Now().UTC().Format("20060102T150405")
			if err := os.Rename(keyPath, old); err != nil && !os.IsNotExist(err) {
				return err
			}
			pub, err := newServiceKey(keyPath)
			if err != nil {
				return err
			}
			lid, err := mesh.Libp2pID(pub)
			if err != nil {
				return err
			}
			m.Peers[idx] = ea.PeerEntry{ID: id, PublicKey: sig.EncodePublic(pub), Libp2pID: lid, Capabilities: []string{ea.CapWitness, ea.CapSigner}, Status: ea.StatusActive}
			fmt.Printf("new identity key for %s written; old key kept at %s (delete it securely). The peer must start with a fresh state directory.\n", id, old)
		}
		m.Version++
		m.IssuedAt = ea.NowString()
		return c.save("membership", ea.FileManifest, m)
	case "trust-iam-key":
		kid := fs.String("kid", "", "new key id")
		pub := fs.String("pub", "", "public key (base64url)")
		retire := fs.String("retire", "", "kid to retire")
		c, err := loadEA(fs, rest)
		if err != nil {
			return err
		}
		t := c.bundle.Trust
		if *kid != "" {
			if _, err := sig.DecodePublic(*pub); err != nil {
				return err
			}
			t.NormalIAMKeys = append(t.NormalIAMKeys, ea.IAMKey{Kid: *kid, PublicKey: *pub, NotBefore: ea.NowString()})
		}
		for i := range t.NormalIAMKeys {
			if t.NormalIAMKeys[i].Kid == *retire {
				t.NormalIAMKeys[i].Retired = true
			}
		}
		t.Version++
		t.IssuedAt = ea.NowString()
		return c.save("trust-config", ea.FileTrust, t)
	case "pin-policy":
		pdir := fs.String("policy", filepath.Join("backend", "policy"), "policy directory")
		c, err := loadEA(fs, rest)
		if err != nil {
			return err
		}
		h, err := policy.BundleHash(*pdir)
		if err != nil {
			return err
		}
		t := c.bundle.Trust
		t.PolicyBundleHash, t.Version, t.IssuedAt = h, t.Version+1, ea.NowString()
		return c.save("trust-config", ea.FileTrust, t)
	case "set-release-key":
		fp := fs.String("fingerprint", "", "SHA256 fingerprint printed by 'ssh-keygen -lf RELEASE_KEY.pub'")
		c, err := loadEA(fs, rest)
		if err != nil {
			return err
		}
		t := c.bundle.Trust
		t.ReleaseSigningKey, t.Version, t.IssuedAt = *fp, t.Version+1, ea.NowString()
		return c.save("trust-config", ea.FileTrust, t)
	case "capsule":
		return cmdCapsule(rest)
	case "show":
		dir := fs.String("dir", "deploy", "deployment directory")
		_ = fs.Parse(rest)
		b, err := ea.LoadBundle(layout{*dir}.public())
		if err != nil {
			return err
		}
		fmt.Printf("EA key %s\nmanifest v%d:\n", sig.Fingerprint(b.EAPub), b.Manifest.Version)
		for _, p := range b.Manifest.Peers {
			k, _ := sig.DecodePublic(p.PublicKey)
			fmt.Printf("  %-7s %-8s %v %s\n", p.ID, p.Status, p.Capabilities, sig.Fingerprint(k))
		}
		fmt.Printf("operators v%d:\n", b.Directory.Version)
		for _, o := range b.Directory.Operators {
			fp := "-"
			if k, err := sig.DecodePublic(o.SigningPublicKey); err == nil {
				fp = sig.Fingerprint(k)
			}
			fmt.Printf("  %-12s %-8s %v key %s\n", o.ID, o.Status, o.Roles, fp)
		}
		fmt.Printf("trust config v%d: policy %s, IAM keys %d, release key %q\ncapsules: %d\n", b.Trust.Version, b.Trust.PolicyBundleHash[:16], len(b.Trust.NormalIAMKeys), b.Trust.ReleaseSigningKey, len(b.Capsules))
		for _, cp := range b.Capsules {
			fmt.Printf("  v%d %s %s valid until %s revoked=%v\n", cp.Version, cp.Workload, cp.CapsuleHash[:16], cp.ValidUntil, cp.Revoked)
		}
		return nil
	}
	return fmt.Errorf("unknown ea command %q", sub)
}

func cmdCapsule(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: reclaim ea capsule create|revoke ...")
	}
	fs := flag.NewFlagSet("ea capsule", flag.ExitOnError)
	switch args[0] {
	case "create":
		bin := fs.String("binary", "", "path of the workload binary (the phoenix binary payment-api runs)")
		cfg := fs.String("config", "", "path of the workload config file")
		workload := fs.String("workload", "payment-api", "workload identity")
		actions := fs.String("actions", "ledger:read,ledger:write", "allowed actions")
		days := fs.Int("valid-days", 30, "validity in days")
		commit := fs.String("source-commit", "", "source commit (git rev-parse HEAD)")
		c, err := loadEA(fs, args[1:])
		if err != nil {
			return err
		}
		img, err := fileDigestHex(*bin)
		if err != nil {
			return err
		}
		ch, err := fileDigestHex(*cfg)
		if err != nil {
			return err
		}
		var envs []ea.Envelope
		_ = ea.ReadJSON(filepath.Join(c.l.public(), ea.FileCapsules), &envs)
		var prev string
		var ver int64
		for _, cp := range c.bundle.Capsules {
			if cp.Version > ver {
				ver, prev = cp.Version, cp.CapsuleHash
			}
		}
		acts := strings.Split(*actions, ",")
		sort.Strings(acts)
		cp := ea.Capsule{Version: ver + 1, Workload: *workload, ImageDigest: img, ConfigHash: ch, SourceCommit: *commit, BuiltAt: ea.NowString(),
			ValidUntil: time.Now().UTC().AddDate(0, 0, *days).Format(time.RFC3339), AllowedActions: acts, PreviousCapsuleHash: prev}
		cp.CapsuleHash = cp.ComputeHash()
		env, err := ea.SignDoc(c.key, "capsule-provenance", cp)
		if err != nil {
			return err
		}
		envs = append(envs, env)
		if err := ea.WriteJSON(filepath.Join(c.l.public(), ea.FileCapsules), envs); err != nil {
			return err
		}
		fmt.Printf("capsule v%d %s signed (image %s, config %s). Peers witness it within seconds.\n", cp.Version, cp.CapsuleHash[:16], img[:19], ch[:19])
		return nil
	case "revoke":
		hash := fs.String("hash", "", "capsule hash")
		c, err := loadEA(fs, args[1:])
		if err != nil {
			return err
		}
		var envs []ea.Envelope
		if err := ea.ReadJSON(filepath.Join(c.l.public(), ea.FileCapsules), &envs); err != nil {
			return err
		}
		var ver int64
		var target *ea.Capsule
		for i, cp := range c.bundle.Capsules {
			if cp.Version > ver {
				ver = cp.Version
			}
			if cp.CapsuleHash == *hash {
				target = &c.bundle.Capsules[i]
			}
		}
		if target == nil {
			return fmt.Errorf("no capsule %s", *hash)
		}
		// Revocation is a new, higher-version provenance document with revoked=true.
		r := *target
		r.Revoked, r.Version = true, ver+1
		r.CapsuleHash = r.ComputeHash()
		env, err := ea.SignDoc(c.key, "capsule-provenance", r)
		if err != nil {
			return err
		}
		filtered := []ea.Envelope{}
		for _, e := range envs {
			var cp ea.Capsule
			if ea.Open(c.bundle.EAPub, e, "capsule-provenance", &cp) == nil && cp.CapsuleHash == *hash {
				continue // drop the revoked capsule's provenance: it can no longer be witnessed or used
			}
			filtered = append(filtered, e)
		}
		filtered = append(filtered, env) // higher-version revoked marker keeps the capsule set's anti-rollback mark
		if err := ea.WriteJSON(filepath.Join(c.l.public(), ea.FileCapsules), filtered); err != nil {
			return err
		}
		fmt.Println("capsule revoked; peers re-evaluate trusted capsules on the next document reload")
		return nil
	}
	return fmt.Errorf("unknown capsule command %q", args[0])
}
