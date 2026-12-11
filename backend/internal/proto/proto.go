// Package proto defines every signed object exchanged in RECLAIM v2
// (ARCHITECTURE_V2 §7.2, §8.1, §9.3, §9.5, §11, §16.5).
package proto

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/phoenixmesh/phoenixmesh/internal/canon"
	"github.com/phoenixmesh/phoenixmesh/internal/sig"
)

const TimeFormat = time.RFC3339

func FormatTime(t time.Time) string { return t.UTC().Format(TimeFormat) }

func ParseTime(s string) (time.Time, error) { return time.Parse(TimeFormat, s) }

// Hash is the hex SHA-256 of the canonical encoding of v.
func Hash(v any) string { return canon.MustHashHex(v) }

// ---------------- operator-signed payloads ----------------

type Scope struct {
	Workloads   []string `json:"workloads"`
	Resources   []string `json:"resources"`
	Permissions []string `json:"permissions"`
}

const (
	IncidentRecovery           = "SIGNING_KEY_COMPROMISE"
	IncidentSuspiciousActivity = "SUSPICIOUS_ACTIVITY"
	IncidentIAMUnavailable     = "IAM_UNAVAILABLE"
)

// Declaration: an operator declares an incident (and optionally requests recovery).
type Declaration struct {
	IncidentID          string   `json:"incident_id"`
	IncidentType        string   `json:"incident_type"`
	Summary             string   `json:"summary"`
	Initiator           string   `json:"initiator"`
	EvidenceHashes      []string `json:"evidence_hashes"`
	RequestsRecovery    bool     `json:"requests_recovery"`
	CapsuleHash         string   `json:"capsule_hash,omitempty"`
	Scope               *Scope   `json:"scope,omitempty"`
	MaxCredentialTTLSec int64    `json:"max_credential_ttl_seconds,omitempty"`
	EpochLifetimeSec    int64    `json:"epoch_lifetime_seconds,omitempty"`
	CreatedAt           string   `json:"created_at"`
	ExpiresAt           string   `json:"expires_at"` // approval deadline: ≤ 15 min after created_at
}

type Approval struct {
	IncidentID      string `json:"incident_id"`
	DeclarationHash string `json:"declaration_hash"`
	EpochID         string `json:"epoch_id"`
	CapsuleHash     string `json:"capsule_hash"`
	Scope           Scope  `json:"scope"`
	Initiator       string `json:"initiator"`
	Approver        string `json:"approver"`
	CreatedAt       string `json:"created_at"`
	ExpiresAt       string `json:"expires_at"` // = epoch expiry, ≤ 10 min after created_at
}

type Rejection struct {
	IncidentID      string `json:"incident_id"`
	DeclarationHash string `json:"declaration_hash"`
	Approver        string `json:"approver"`
	Reason          string `json:"reason"`
	CreatedAt       string `json:"created_at"`
	ExpiresAt       string `json:"expires_at"`
}

type EpochRevocation struct {
	EpochID           string `json:"epoch_id"`
	AuthorizationHash string `json:"authorization_hash"`
	IncidentID        string `json:"incident_id"`
	Reason            string `json:"reason"`
	Revoker           string `json:"revoker"`
	CreatedAt         string `json:"created_at"`
	ExpiresAt         string `json:"expires_at"`
}

type IssuerCompromise struct {
	Issuer         string   `json:"issuer"`
	Kid            string   `json:"kid"`
	DistrustFrom   string   `json:"distrust_from"`
	Reason         string   `json:"reason"`
	EvidenceHashes []string `json:"evidence_hashes"`
	IncidentID     string   `json:"incident_id"`
	Analyst        string   `json:"analyst"`
	CreatedAt      string   `json:"created_at"`
	ExpiresAt      string   `json:"expires_at"`
}

// OperatorSignature is exactly what `reclaim sign` outputs (§6.5 step 6).
type OperatorSignature struct {
	Domain         string `json:"domain"`
	PayloadHash    string `json:"payload_hash"`
	OperatorID     string `json:"operator_id"`
	KeyFingerprint string `json:"key_fingerprint"`
	Signature      string `json:"signature"`
}

// Signed pairs a payload with its operator signature.
type Signed[T any] struct {
	Payload T                 `json:"payload"`
	Sig     OperatorSignature `json:"operator_signature"`
}

// VerifyOperator checks that s is a valid signature by pub over payload in domain d.
func VerifyOperator(pub ed25519.PublicKey, d sig.Domain, payload any, s OperatorSignature) error {
	if s.Domain != string(d) {
		return fmt.Errorf("signature domain %q does not match %q", s.Domain, d)
	}
	h, err := canon.Hash(payload)
	if err != nil {
		return err
	}
	if fmt.Sprintf("%x", h[:]) != s.PayloadHash {
		return errors.New("signature payload hash does not match payload")
	}
	if s.KeyFingerprint != sig.Fingerprint(pub) {
		return errors.New("signature key fingerprint does not match the operator's enrolled key")
	}
	return sig.VerifyMessage(pub, sig.MessageFromHash(d, h[:]), s.Signature)
}

// SignOperator produces an OperatorSignature (used by reclaim sign and tests).
func SignOperator(priv ed25519.PrivateKey, operatorID string, d sig.Domain, payload any) (OperatorSignature, error) {
	h, err := canon.Hash(payload)
	if err != nil {
		return OperatorSignature{}, err
	}
	s := ed25519.Sign(priv, sig.MessageFromHash(d, h[:]))
	return OperatorSignature{Domain: string(d), PayloadHash: fmt.Sprintf("%x", h[:]), OperatorID: operatorID,
		KeyFingerprint: sig.Fingerprint(priv.Public().(ed25519.PublicKey)), Signature: base64.RawURLEncoding.EncodeToString(s)}, nil
}

// ---------------- signing requests (console → reclaim sign) ----------------

const (
	RequestPrefix   = "RECLAIM-SIGN-REQUEST-v2:"
	SignaturePrefix = "RECLAIM-SIGNATURE-v2:"
)

type SigningRequest struct {
	Domain      string          `json:"domain"`
	Payload     json.RawMessage `json:"payload"`
	PayloadHash string          `json:"payload_hash"`
	ShortCode   string          `json:"short_code"`
}

// NewSigningRequest canonicalises payload and computes hash and short code.
func NewSigningRequest(d sig.Domain, payload any) (SigningRequest, error) {
	raw, err := canon.Marshal(payload)
	if err != nil {
		return SigningRequest{}, err
	}
	h := sha256.Sum256(raw)
	hx := fmt.Sprintf("%x", h[:])
	return SigningRequest{Domain: string(d), Payload: raw, PayloadHash: hx, ShortCode: strings.ToUpper(hx[:6])}, nil
}

func (r SigningRequest) Block() (string, error) {
	b, err := json.Marshal(r)
	if err != nil {
		return "", err
	}
	return RequestPrefix + base64.RawURLEncoding.EncodeToString(b), nil
}

func ParseRequestBlock(s string) (SigningRequest, error) {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, RequestPrefix) {
		return SigningRequest{}, errors.New("not a RECLAIM signing request")
	}
	b, err := base64.RawURLEncoding.DecodeString(strings.Join(strings.Fields(strings.TrimPrefix(s, RequestPrefix)), ""))
	if err != nil {
		return SigningRequest{}, errors.New("signing request is not valid base64url")
	}
	var r SigningRequest
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return SigningRequest{}, err
	}
	return r, nil
}

func SignatureBlock(s OperatorSignature) (string, error) {
	b, err := json.Marshal(s)
	if err != nil {
		return "", err
	}
	return SignaturePrefix + base64.RawURLEncoding.EncodeToString(b), nil
}

func ParseSignatureBlock(s string) (OperatorSignature, error) {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, SignaturePrefix) {
		return OperatorSignature{}, errors.New("not a RECLAIM signature block")
	}
	b, err := base64.RawURLEncoding.DecodeString(strings.Join(strings.Fields(strings.TrimPrefix(s, SignaturePrefix)), ""))
	if err != nil {
		return OperatorSignature{}, errors.New("signature block is not valid base64url")
	}
	var o OperatorSignature
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&o); err != nil {
		return OperatorSignature{}, err
	}
	return o, nil
}

// ---------------- authorization, votes ----------------

type Authorization struct {
	EpochID             string   `json:"epoch_id"`
	IncidentID          string   `json:"incident_id"`
	DeclarationHash     string   `json:"declaration_hash"`
	ApprovalHash        string   `json:"approval_hash"`
	TrustSnapshotHash   string   `json:"trust_snapshot_hash"` // capsule hash
	Workloads           []string `json:"workloads"`
	Resources           []string `json:"resources"`
	Permissions         []string `json:"permissions"`
	MaxCredentialTTLSec int64    `json:"max_credential_ttl_seconds"`
	CreatedAt           string   `json:"created_at"`
	ExpiresAt           string   `json:"expires_at"`
	IssuerPublicKey     string   `json:"issuer_public_key"`
	MembershipVersion   int64    `json:"membership_version"`
	Variant             string   `json:"variant,omitempty"` // lab-only: marks a deliberately conflicting authorization
}

func (a Authorization) Hash() string { return Hash(a) }

// Window returns the validity interval.
func (a Authorization) Window() (time.Time, time.Time, error) {
	c, err := ParseTime(a.CreatedAt)
	if err != nil {
		return c, c, err
	}
	e, err := ParseTime(a.ExpiresAt)
	return c, e, err
}

// Overlaps reports whether two authorizations have overlapping validity.
func Overlaps(a, b Authorization) bool {
	as, ae, err1 := a.Window()
	bs, be, err2 := b.Window()
	if err1 != nil || err2 != nil {
		return true
	}
	return as.Before(be) && bs.Before(ae)
}

type Vote struct {
	AuthorizationHash string `json:"authorization_hash"`
	EpochID           string `json:"epoch_id"`
	IncidentID        string `json:"incident_id"`
	ApprovalHash      string `json:"approval_hash"`
	CapsuleHash       string `json:"capsule_hash"`
	ExpiresAt         string `json:"expires_at"`
	PeerID            string `json:"peer_id"`
	SignedAt          string `json:"signed_at"`
}

type SignedVote struct {
	Vote      Vote   `json:"vote"`
	Signature string `json:"signature"`
}

// Bundle is everything the ledger and peers need to verify an epoch.
type Bundle struct {
	Authorization Authorization       `json:"authorization"`
	Declaration   Signed[Declaration] `json:"declaration"`
	Approval      Signed[Approval]    `json:"approval"`
	Votes         []SignedVote        `json:"votes"`
}

type Proposal struct {
	Authorization Authorization       `json:"authorization"`
	Declaration   Signed[Declaration] `json:"declaration"`
	Approval      Signed[Approval]    `json:"approval"`
}

// ---------------- capsule witness, challenge ----------------

type Witness struct {
	CapsuleHash string `json:"capsule_hash"`
	PeerID      string `json:"peer_id"`
	WitnessedAt string `json:"witnessed_at"`
}

type SignedWitness struct {
	Witness   Witness `json:"witness"`
	Signature string  `json:"signature"`
}

type Challenge struct {
	Nonce string `json:"nonce"`
}

type ChallengeResponse struct {
	Nonce             string   `json:"nonce"`
	PeerID            string   `json:"peer_id"`
	At                string   `json:"at"`
	MembershipVersion int64    `json:"membership_version"`
	VerifiedLinks     []string `json:"verified_links"` // peers this peer has received valid signed gossip from in the last 8 s
	Lab               bool     `json:"lab_simulated_offline,omitempty"`
}

type SignedChallengeResponse struct {
	Response  ChallengeResponse `json:"response"`
	Signature string            `json:"signature"`
}

// ---------------- revocation (§9.3, §9.5) ----------------

const (
	ERSourceOperator     = "operator"
	ERSourceEquivocation = "equivocation"
	ERSourcePeers        = "peers"

	EvidenceConflicting      = "conflicting_authorization"
	EvidenceSignerQuarantine = "signer_quarantined"
	EvidenceCapsuleInvalid   = "capsule_invalidated"
	EvidenceIssuerCompromise = "issuer_compromise"
)

type PeerRevocationVote struct {
	EpochID           string `json:"epoch_id"`
	AuthorizationHash string `json:"authorization_hash"`
	EvidenceType      string `json:"evidence_type"`
	EvidenceHash      string `json:"evidence_hash"`
	PeerID            string `json:"peer_id"`
	SignedAt          string `json:"signed_at"`
}

type SignedPeerRevocationVote struct {
	Vote      PeerRevocationVote `json:"vote"`
	Signature string             `json:"signature"`
}

// EquivocationProof: two votes by the same peer for different, overlapping authorizations.
type EquivocationProof struct {
	PeerID string        `json:"peer_id"`
	AuthA  Authorization `json:"authorization_a"`
	VoteA  SignedVote    `json:"vote_a"`
	AuthB  Authorization `json:"authorization_b"`
	VoteB  SignedVote    `json:"vote_b"`
}

func (p EquivocationProof) Hash() string { return Hash(p) }

// ER is an epoch-revocation statement: valid from exactly one of three sources.
type ER struct {
	EpochID           string                     `json:"epoch_id"`
	AuthorizationHash string                     `json:"authorization_hash"`
	Source            string                     `json:"source"`
	Reason            string                     `json:"reason"`
	Operator          *Signed[EpochRevocation]   `json:"operator,omitempty"`
	Equivocation      *EquivocationProof         `json:"equivocation,omitempty"`
	PeerVotes         []SignedPeerRevocationVote `json:"peer_votes,omitempty"`
}

func (r ER) Hash() string { return Hash(r) }

type RevocationAck struct {
	RevocationHash string `json:"revocation_hash"`
	EpochID        string `json:"epoch_id"`
	StoredAt       string `json:"stored_at"`
	PeerID         string `json:"peer_id"`
}

type SignedAck struct {
	Ack       RevocationAck `json:"ack"`
	Signature string        `json:"signature"`
}

type Receipt struct {
	RevocationHash string `json:"revocation_hash"`
	EpochID        string `json:"epoch_id"`
	Kind           string `json:"kind"` // epoch-revocation | issuer-compromise | equivocation
	ReceivedAt     string `json:"received_at"`
	TrustSeq       int64  `json:"trust_seq"`
	FenceTxnSeq    int64  `json:"fence_txn_seq"`
}

type SignedReceipt struct {
	Receipt   Receipt `json:"receipt"`
	Signature string  `json:"signature"`
}

// TrustPush is what coordinator or peers push to the ledger.
type TrustPush struct {
	ER               *ER                       `json:"er,omitempty"`
	Equivocation     *EquivocationProof        `json:"equivocation,omitempty"`
	IssuerCompromise *Signed[IssuerCompromise] `json:"issuer_compromise,omitempty"`
}

func (p TrustPush) Hash() string {
	switch {
	case p.ER != nil:
		return p.ER.Hash()
	case p.Equivocation != nil:
		return p.Equivocation.Hash()
	case p.IssuerCompromise != nil:
		return Hash(p.IssuerCompromise)
	}
	return ""
}

// ---------------- status statements (§9.3.3) ----------------

const (
	StateLive    = "LIVE"
	StateRevoked = "REVOKED"
	StateUnknown = "UNKNOWN"
)

type StatusRequest struct {
	EpochID           string `json:"epoch_id"`
	AuthorizationHash string `json:"authorization_hash"`
	Nonce             string `json:"nonce"`
}

type Statement struct {
	Nonce             string              `json:"nonce"`
	EpochID           string              `json:"epoch_id"`
	AuthorizationHash string              `json:"authorization_hash"`
	State             string              `json:"state"`
	Revocations       []ER                `json:"revocations"`
	Equivocations     []EquivocationProof `json:"equivocations"`
	RevocationDigest  string              `json:"revocation_digest"`
	MembershipVersion int64               `json:"membership_version"`
	PeerTime          string              `json:"peer_time"`
	PeerID            string              `json:"peer_id"`
}

type SignedStatement struct {
	Statement Statement `json:"statement"`
	Signature string    `json:"signature"`
}

// Digest is the anti-entropy summary of a revocation set.
type Digest struct {
	Count  int    `json:"count"`
	SHA256 string `json:"sha256"`
}

// ---------------- audit checkpoints (§11) ----------------

type Checkpoint struct {
	Seq                int64  `json:"seq"`
	HeadHash           string `json:"head_hash"`
	PrevCheckpointHash string `json:"prev_checkpoint_hash"`
	At                 string `json:"at"`
}

func (c Checkpoint) Hash() string { return Hash(c) }

type CheckpointSig struct {
	CheckpointHash string `json:"checkpoint_hash"`
	Seq            int64  `json:"seq"`
	HeadHash       string `json:"head_hash"`
	PeerID         string `json:"peer_id"`
}

type SignedCheckpointSig struct {
	Sig       CheckpointSig `json:"checkpoint_sig"`
	Signature string        `json:"signature"`
}

// ---------------- gateway assertion (§6.4) ----------------

type Assertion struct {
	OperatorID      string `json:"operator_id"`
	SessionID       string `json:"session_id"`
	AuthTime        string `json:"auth_time"`
	RequestMethod   string `json:"request_method"`
	RequestPath     string `json:"request_path"`
	RequestBodyHash string `json:"request_body_hash"`
	IssuedAt        string `json:"iat"`
	ExpiresAt       string `json:"exp"`
	Nonce           string `json:"nonce"`
}

type SignedAssertion struct {
	Assertion Assertion `json:"assertion"`
	Signature string    `json:"signature"`
}

const AssertionHeader = "X-Reclaim-Assertion"

func EncodeAssertion(a SignedAssertion) (string, error) {
	b, err := json.Marshal(a)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// DecodeAssertion decodes without rejecting unknown fields: role-like fields are
// detected and reported as an anomaly by the receiver (R6).
func DecodeAssertion(s string) (SignedAssertion, map[string]any, error) {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return SignedAssertion{}, nil, errors.New("assertion: bad encoding")
	}
	var a SignedAssertion
	if err := json.Unmarshal(b, &a); err != nil {
		return a, nil, err
	}
	var raw map[string]any
	_ = json.Unmarshal(b, &raw)
	return a, raw, nil
}

func BodyHash(b []byte) string {
	h := sha256.Sum256(b)
	return fmt.Sprintf("%x", h[:])
}
