package crypto

import (
	"crypto/ed25519"
	"errors"
)

// SignatureDomain names the single purpose a member-key signature may serve.
// Every member-key signature over a hash is made over DomainMessage(domain,
// hash), never over the bare hash, so a signature produced for one purpose
// can never verify for another.
type SignatureDomain string

const (
	// DomainCapsuleWitness: a peer witnessed a Trust Capsule hash.
	DomainCapsuleWitness SignatureDomain = "phoenixmesh/v1/capsule-witness"
	// DomainEpochVote: a peer voted for a recovery epoch authorization hash.
	DomainEpochVote SignatureDomain = "phoenixmesh/v1/epoch-vote"
)

// DomainMessage returns the exact bytes signed for domain d over hash:
//
//	<domain> "\n" <hash>
//
// hash must be a canonical SHA-256 digest as produced by Hash (64 lowercase
// hex characters). The domain strings differ within their own bytes, so no
// message in one domain can equal a message in another, whatever the hash.
func DomainMessage(d SignatureDomain, hash string) ([]byte, error) {
	switch d {
	case DomainCapsuleWitness, DomainEpochVote:
	default:
		return nil, errors.New("unknown signature domain")
	}
	if !isCanonicalHash(hash) {
		return nil, errors.New("signed hash must be 64 lowercase hex characters")
	}
	return []byte(string(d) + "\n" + hash), nil
}

// SignDomain signs hash for exactly one purpose.
func SignDomain(priv ed25519.PrivateKey, d SignatureDomain, hash string) (string, error) {
	msg, err := DomainMessage(d, hash)
	if err != nil {
		return "", err
	}
	return Sign(priv, msg), nil
}

// VerifyDomain reports whether sig is pub's signature over hash in domain d.
// There is no fallback to unprefixed signatures. A missing or malformed public
// key (for example, an identity absent from membership) verifies nothing.
func VerifyDomain(pub ed25519.PublicKey, d SignatureDomain, hash, sig string) bool {
	if len(pub) != ed25519.PublicKeySize {
		return false
	}
	msg, err := DomainMessage(d, hash)
	if err != nil {
		return false
	}
	return Verify(pub, msg, sig)
}

// IsCanonicalHash reports whether h is a SHA-256 digest in the canonical form
// produced by Hash: 64 lowercase hex characters.
func IsCanonicalHash(h string) bool { return isCanonicalHash(h) }

func isCanonicalHash(h string) bool {
	if len(h) != 64 {
		return false
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
