// Package ea defines the Enrollment Authority documents (ARCHITECTURE_V2 §5.2):
// membership manifest, operator directory, trust configuration and capsule
// provenance. Each is canonical JSON signed by the offline EA key in its own domain.
package ea

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"

	"crypto/pbkdf2"

	"github.com/phoenixmesh/phoenixmesh/internal/canon"
	"github.com/phoenixmesh/phoenixmesh/internal/sig"
)

const (
	Threshold     = 3
	PeerCount     = 5
	StatusActive  = "ACTIVE"
	StatusRevoked = "REVOKED"
	CapWitness    = "WITNESS"
	CapSigner     = "SIGNER"
	CapObserver   = "OBSERVER"
	PBKDF2Iter    = 600_000
	FileEAPub     = "ea.pub"
	FileManifest  = "manifest.json"
	FileDirectory = "operators.json"
	FileTrust     = "trust.json"
	FileCapsules  = "capsules.json"
	FileServiceCA = "ca.crt"
	FileConsoleCA = "console-ca.crt"
)

// Envelope is a signed EA document.
type Envelope struct {
	Type      string          `json:"type"`
	Doc       json.RawMessage `json:"doc"`
	Signature string          `json:"signature"`
}

type PeerEntry struct {
	ID           string   `json:"id"`
	PublicKey    string   `json:"public_key"`
	Libp2pID     string   `json:"libp2p_id"`
	Capabilities []string `json:"capabilities"`
	Status       string   `json:"status"`
	RevokedAt    string   `json:"revoked_at,omitempty"`
	Reason       string   `json:"reason,omitempty"`
}

type Manifest struct {
	Version   int64       `json:"version"`
	IssuedAt  string      `json:"issued_at"`
	Threshold int64       `json:"threshold"`
	Peers     []PeerEntry `json:"peers"`
}

type PasswordVerifier struct {
	Salt       string `json:"salt"`
	Iterations int64  `json:"iterations"`
	Hash       string `json:"hash"`
}

type Operator struct {
	ID               string           `json:"id"`
	DisplayName      string           `json:"display_name"`
	Roles            []string         `json:"roles"`
	SigningPublicKey string           `json:"signing_public_key"`
	Password         PasswordVerifier `json:"password_verifier"`
	Status           string           `json:"status"`
}

type Directory struct {
	Version   int64      `json:"version"`
	IssuedAt  string     `json:"issued_at"`
	Operators []Operator `json:"operators"`
}

type IAMKey struct {
	Kid       string `json:"kid"`
	PublicKey string `json:"public_key"`
	NotBefore string `json:"not_before"`
	Retired   bool   `json:"retired,omitempty"`
}

type Workload struct {
	Identity    string   `json:"identity"`
	Permissions []string `json:"permissions"`
}

type TrustConfig struct {
	Version             int64               `json:"version"`
	IssuedAt            string              `json:"issued_at"`
	NormalIAMKeys       []IAMKey            `json:"normal_iam_keys"`
	ReleaseSigningKey   string              `json:"release_signing_key_fingerprint"`
	LedgerReceiptKey    string              `json:"ledger_receipt_public_key"`
	AuditPublicKey      string              `json:"audit_public_key"`
	GatewayAssertionKey string              `json:"gateway_assertion_public_key"`
	PolicyBundleHash    string              `json:"policy_bundle_hash"`
	Workloads           map[string]Workload `json:"workload_roles"`
	MaxEpochLifetimeSec int64               `json:"max_epoch_lifetime_seconds"`
	MaxCredentialTTLSec int64               `json:"max_credential_ttl_seconds"`
	ClockSkewSec        int64               `json:"clock_skew_seconds"`
	ResourceNames       []string            `json:"resources"`
}

type Capsule struct {
	Version             int64    `json:"version"`
	CapsuleHash         string   `json:"capsule_hash"`
	Workload            string   `json:"workload"`
	ImageDigest         string   `json:"image_digest"`
	ConfigHash          string   `json:"config_hash"`
	SourceCommit        string   `json:"source_commit"`
	BuiltAt             string   `json:"built_at"`
	ValidUntil          string   `json:"valid_until"`
	AllowedActions      []string `json:"allowed_actions"`
	PreviousCapsuleHash string   `json:"previous_capsule_hash,omitempty"`
	Revoked             bool     `json:"revoked,omitempty"`
}

// CapsuleBody is what capsule_hash covers.
type CapsuleBody struct {
	Workload       string   `json:"workload"`
	ImageDigest    string   `json:"image_digest"`
	ConfigHash     string   `json:"config_hash"`
	AllowedActions []string `json:"allowed_actions"`
	Version        int64    `json:"version"`
}

func (c Capsule) ComputeHash() string {
	acts := append([]string(nil), c.AllowedActions...)
	sort.Strings(acts)
	return canon.MustHashHex(CapsuleBody{Workload: c.Workload, ImageDigest: c.ImageDigest, ConfigHash: c.ConfigHash, AllowedActions: acts, Version: c.Version})
}

func (c Capsule) Valid(now time.Time) error {
	if c.Revoked {
		return errors.New("capsule revoked")
	}
	if c.CapsuleHash != c.ComputeHash() {
		return errors.New("capsule hash does not match its contents")
	}
	vu, err := time.Parse(time.RFC3339, c.ValidUntil)
	if err != nil || !now.Before(vu) {
		return errors.New("capsule expired")
	}
	return nil
}

func domainFor(t string) (sig.Domain, error) {
	switch t {
	case "membership":
		return sig.EAMembership, nil
	case "operators":
		return sig.EAOperators, nil
	case "trust-config":
		return sig.EATrustConfig, nil
	case "capsule-provenance":
		return sig.EACapsuleProvenance, nil
	}
	return "", fmt.Errorf("ea: unknown document type %q", t)
}

// SignDoc signs doc as type t with the EA key.
func SignDoc(eaKey ed25519.PrivateKey, t string, doc any) (Envelope, error) {
	d, err := domainFor(t)
	if err != nil {
		return Envelope{}, err
	}
	raw, err := canon.Marshal(doc)
	if err != nil {
		return Envelope{}, err
	}
	s, err := sig.Sign(eaKey, d, json.RawMessage(raw))
	if err != nil {
		return Envelope{}, err
	}
	return Envelope{Type: t, Doc: raw, Signature: s}, nil
}

// Open verifies an envelope of type t and decodes it into out.
func Open(eaPub ed25519.PublicKey, env Envelope, t string, out any) error {
	if env.Type != t {
		return fmt.Errorf("ea: expected %s document, got %s", t, env.Type)
	}
	d, err := domainFor(t)
	if err != nil {
		return err
	}
	if err := sig.Verify(eaPub, d, env.Doc, env.Signature); err != nil {
		return fmt.Errorf("ea: %s signature: %w", t, err)
	}
	dec := json.NewDecoder(bytesReader(env.Doc))
	dec.DisallowUnknownFields()
	return dec.Decode(out)
}

// ---- operator roles and permissions (ARCHITECTURE_V2 §6.1) ----

const (
	RoleSysAdmin         = "SystemAdministrator"
	RoleSecurityAnalyst  = "SecurityAnalyst"
	RoleRecoveryOperator = "RecoveryOperator"
	RoleRecoveryApprover = "RecoveryApprover"
	RoleAuditor          = "Auditor"
)

var RolePermissions = map[string][]string{
	RoleSysAdmin:         {"incident:view", "peer:view", "peer:manage", "audit:read", "audit:verify", "policy:manage", "simulation:run"},
	RoleSecurityAnalyst:  {"incident:view", "incident:declare", "issuer:declare-compromise", "recovery:revoke", "peer:view", "audit:read", "audit:verify", "simulation:run", "payment:test"},
	RoleRecoveryOperator: {"incident:view", "incident:declare", "recovery:initiate", "recovery:revoke", "peer:view", "audit:read", "payment:test"},
	RoleRecoveryApprover: {"incident:view", "recovery:approve", "recovery:revoke", "peer:view", "audit:read"},
	RoleAuditor:          {"incident:view", "peer:view", "audit:read", "audit:verify"},
}

// Permissions returns the sorted union of permissions for roles.
func Permissions(roles []string) []string {
	set := map[string]bool{}
	for _, r := range roles {
		for _, p := range RolePermissions[r] {
			set[p] = true
		}
	}
	out := make([]string, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

func HasPermission(roles []string, perm string) bool {
	for _, p := range Permissions(roles) {
		if p == perm {
			return true
		}
	}
	return false
}

// Validate enforces structural rules R2 on the directory.
func (d Directory) Validate() error {
	seen := map[string]bool{}
	for _, o := range d.Operators {
		if o.ID == "" || seen[o.ID] {
			return fmt.Errorf("directory: missing or duplicate operator id %q", o.ID)
		}
		seen[o.ID] = true
		for _, r := range o.Roles {
			if _, ok := RolePermissions[r]; !ok {
				return fmt.Errorf("directory: operator %s has unknown role %q", o.ID, r)
			}
		}
		if HasPermission(o.Roles, "recovery:approve") && (HasPermission(o.Roles, "recovery:initiate") || HasPermission(o.Roles, "incident:declare")) {
			return fmt.Errorf("directory: operator %s may not hold approve together with initiate/declare (R2)", o.ID)
		}
		if _, err := sig.DecodePublic(o.SigningPublicKey); err != nil && o.SigningPublicKey != "" {
			return fmt.Errorf("directory: operator %s signing key: %w", o.ID, err)
		}
	}
	return nil
}

func (d Directory) Find(id string) (Operator, bool) {
	for _, o := range d.Operators {
		if o.ID == id {
			return o, true
		}
	}
	return Operator{}, false
}

// ActiveOperator returns an ACTIVE operator and their signing key.
func (d Directory) ActiveOperator(id string) (Operator, ed25519.PublicKey, error) {
	o, ok := d.Find(id)
	if !ok {
		return o, nil, fmt.Errorf("operator %s not in directory", id)
	}
	if o.Status != StatusActive {
		return o, nil, fmt.Errorf("operator %s is %s", id, o.Status)
	}
	pub, err := sig.DecodePublic(o.SigningPublicKey)
	if err != nil {
		return o, nil, fmt.Errorf("operator %s has no signing key", id)
	}
	return o, pub, nil
}

// NewPasswordVerifier derives a PBKDF2-SHA256 verifier with a random salt.
func NewPasswordVerifier(password string) (PasswordVerifier, error) {
	if len(password) < 12 {
		return PasswordVerifier{}, errors.New("password must be at least 12 characters")
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return PasswordVerifier{}, err
	}
	h, err := pbkdf2.Key(sha256.New, password, salt, PBKDF2Iter, 32)
	if err != nil {
		return PasswordVerifier{}, err
	}
	return PasswordVerifier{Salt: base64.RawURLEncoding.EncodeToString(salt), Iterations: PBKDF2Iter, Hash: base64.RawURLEncoding.EncodeToString(h)}, nil
}

// Check compares password against the verifier in constant time.
func (v PasswordVerifier) Check(password string) bool {
	salt, err1 := base64.RawURLEncoding.DecodeString(v.Salt)
	want, err2 := base64.RawURLEncoding.DecodeString(v.Hash)
	if err1 != nil || err2 != nil || v.Iterations < 100_000 {
		return false
	}
	got, err := pbkdf2.Key(sha256.New, password, salt, int(v.Iterations), len(want))
	return err == nil && subtle.ConstantTimeCompare(got, want) == 1
}

// ---- manifest helpers ----

func (m Manifest) Peer(id string) (PeerEntry, bool) {
	for _, p := range m.Peers {
		if p.ID == id {
			return p, true
		}
	}
	return PeerEntry{}, false
}

func (p PeerEntry) Has(cap string) bool {
	for _, c := range p.Capabilities {
		if c == cap {
			return true
		}
	}
	return false
}

// ActiveKey returns the public key of an ACTIVE peer.
func (m Manifest) ActiveKey(id string) (ed25519.PublicKey, PeerEntry, error) {
	p, ok := m.Peer(id)
	if !ok {
		return nil, p, fmt.Errorf("peer %s not in manifest v%d", id, m.Version)
	}
	if p.Status != StatusActive {
		return nil, p, fmt.Errorf("peer %s is %s in manifest v%d", id, p.Status, m.Version)
	}
	k, err := sig.DecodePublic(p.PublicKey)
	return k, p, err
}

func (m Manifest) Validate() error {
	if m.Threshold != Threshold {
		return fmt.Errorf("manifest: threshold must be %d", Threshold)
	}
	signers := 0
	seen := map[string]bool{}
	for _, p := range m.Peers {
		if seen[p.ID] {
			return fmt.Errorf("manifest: duplicate peer %s", p.ID)
		}
		seen[p.ID] = true
		if _, err := sig.DecodePublic(p.PublicKey); err != nil {
			return fmt.Errorf("manifest: peer %s: %w", p.ID, err)
		}
		if p.Has(CapSigner) {
			signers++
		}
	}
	if signers > PeerCount {
		return fmt.Errorf("manifest: at most %d signer slots", PeerCount)
	}
	return nil
}

// ---- file helpers ----

func WriteJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func ReadJSON(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

func NowString() string { return time.Now().UTC().Format(time.RFC3339) }
