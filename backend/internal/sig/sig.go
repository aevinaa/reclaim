// Package sig provides domain-separated Ed25519 signatures (ARCHITECTURE_V2 §16.5).
// Every signature is made over: domain || "\n" || SHA-256(canonical body).
package sig

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/phoenixmesh/phoenixmesh/internal/canon"
)

type Domain string

const (
	EAMembership        Domain = "reclaim/v2/ea/membership"
	EAOperators         Domain = "reclaim/v2/ea/operators"
	EATrustConfig       Domain = "reclaim/v2/ea/trust-config"
	EACapsuleProvenance Domain = "reclaim/v2/ea/capsule-provenance"
	OpDeclaration       Domain = "reclaim/v2/operator/declaration"
	OpApproval          Domain = "reclaim/v2/operator/approval"
	OpRejection         Domain = "reclaim/v2/operator/rejection"
	OpEpochRevocation   Domain = "reclaim/v2/operator/epoch-revocation"
	OpIssuerCompromise  Domain = "reclaim/v2/operator/issuer-compromise"
	GatewayAssertion    Domain = "reclaim/v2/gateway/assertion"
	PeerCapsuleWitness  Domain = "reclaim/v2/peer/capsule-witness"
	PeerEpochVote       Domain = "reclaim/v2/peer/epoch-vote"
	PeerRevocationVote  Domain = "reclaim/v2/peer/epoch-revocation-vote"
	PeerRevocationAck   Domain = "reclaim/v2/peer/revocation-ack"
	PeerStatus          Domain = "reclaim/v2/peer/status"
	LedgerReceipt       Domain = "reclaim/v2/ledger/revocation-receipt"
	PeerCheckpoint      Domain = "reclaim/v2/peer/checkpoint"
	PeerChallenge       Domain = "reclaim/v2/peer/challenge"
	AuditEvent          Domain = "reclaim/v2/audit-event"
	AuditSig            Domain = "reclaim/v2/audit-sig"
	gossipPrefix               = "reclaim/v2/gossip/"
)

// Gossip returns the domain for a gossip message type.
func Gossip(msgType string) Domain { return Domain(gossipPrefix + msgType) }

// All lists every fixed domain (gossip domains are derived per type).
func All() []Domain {
	return []Domain{EAMembership, EAOperators, EATrustConfig, EACapsuleProvenance, OpDeclaration, OpApproval,
		OpRejection, OpEpochRevocation, OpIssuerCompromise, GatewayAssertion, PeerCapsuleWitness, PeerEpochVote,
		PeerRevocationVote, PeerRevocationAck, PeerStatus, LedgerReceipt, PeerCheckpoint, PeerChallenge,
		AuditEvent, AuditSig}
}

// OperatorDomains are the domains an operator key may sign with (reclaim sign).
var OperatorDomains = map[Domain]bool{OpDeclaration: true, OpApproval: true, OpRejection: true, OpEpochRevocation: true, OpIssuerCompromise: true}

// Message builds the exact bytes that are signed.
func Message(d Domain, body any) ([]byte, error) {
	h, err := canon.Hash(body)
	if err != nil {
		return nil, err
	}
	return MessageFromHash(d, h[:]), nil
}

// MessageFromHash builds the signed bytes when the payload hash is already known.
func MessageFromHash(d Domain, payloadHash []byte) []byte {
	m := make([]byte, 0, len(d)+1+len(payloadHash))
	m = append(m, d...)
	m = append(m, '\n')
	return append(m, payloadHash...)
}

// Sign signs body in domain d and returns base64url (no padding).
func Sign(priv ed25519.PrivateKey, d Domain, body any) (string, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return "", errors.New("sig: invalid private key")
	}
	m, err := Message(d, body)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, m)), nil
}

// Verify checks a signature produced by Sign.
func Verify(pub ed25519.PublicKey, d Domain, body any, signature string) error {
	m, err := Message(d, body)
	if err != nil {
		return err
	}
	return VerifyMessage(pub, m, signature)
}

// VerifyMessage verifies a base64url signature over raw message bytes.
func VerifyMessage(pub ed25519.PublicKey, m []byte, signature string) error {
	if len(pub) != ed25519.PublicKeySize {
		return errors.New("sig: invalid public key")
	}
	s, err := base64.RawURLEncoding.DecodeString(signature)
	if err != nil || len(s) != ed25519.SignatureSize {
		return errors.New("sig: malformed signature")
	}
	if !ed25519.Verify(pub, m, s) {
		return errors.New("sig: signature does not verify")
	}
	return nil
}

// NewKey generates an Ed25519 key with crypto/rand.
func NewKey() (ed25519.PublicKey, ed25519.PrivateKey, error) { return ed25519.GenerateKey(rand.Reader) }

func EncodePublic(pub ed25519.PublicKey) string { return base64.RawURLEncoding.EncodeToString(pub) }

func DecodePublic(s string) (ed25519.PublicKey, error) {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("sig: invalid public key encoding")
	}
	return ed25519.PublicKey(b), nil
}

// Fingerprint is the first 16 hex characters of SHA-256 of the public key.
func Fingerprint(pub ed25519.PublicKey) string {
	h := sha256.Sum256(pub)
	return hex.EncodeToString(h[:8])
}

// EncodeSeed / DecodeSeed store private keys as base64url seeds in key files.
func EncodeSeed(priv ed25519.PrivateKey) string {
	return base64.RawURLEncoding.EncodeToString(priv.Seed())
}

func DecodeSeed(s string) (ed25519.PrivateKey, error) {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || len(b) != ed25519.SeedSize {
		return nil, errors.New("sig: invalid seed encoding")
	}
	return ed25519.NewKeyFromSeed(b), nil
}
