// Package token issues and verifies EdDSA JWTs (normal-IAM and recovery
// credentials, ARCHITECTURE_V2 §9.4). Recovery tokens are bound to the
// workload's client certificate with cnf.x5t#S256 (RFC 8705).
package token

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

type Confirmation struct {
	X5tS256 string `json:"x5t#S256"`
}

type Claims struct {
	Issuer            string        `json:"iss"`
	Subject           string        `json:"sub"`
	Audience          string        `json:"aud"`
	ID                string        `json:"jti"`
	IssuedAt          int64         `json:"iat"`
	NotBefore         int64         `json:"nbf"`
	Expires           int64         `json:"exp"`
	Kid               string        `json:"kid,omitempty"`
	Permissions       []string      `json:"permissions"`
	EpochID           string        `json:"epoch_id,omitempty"`
	AuthorizationHash string        `json:"authorization_hash,omitempty"`
	CapsuleHash       string        `json:"capsule_hash,omitempty"`
	Cnf               *Confirmation `json:"cnf,omitempty"`
}

type header struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
	Kid string `json:"kid"`
}

var enc = base64.RawURLEncoding

// Sign produces a compact JWS with alg EdDSA.
func Sign(priv ed25519.PrivateKey, kid string, c Claims) (string, error) {
	h, err := json.Marshal(header{Alg: "EdDSA", Typ: "JWT", Kid: kid})
	if err != nil {
		return "", err
	}
	p, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	input := enc.EncodeToString(h) + "." + enc.EncodeToString(p)
	return input + "." + enc.EncodeToString(ed25519.Sign(priv, []byte(input))), nil
}

// Parse decodes header kid and claims WITHOUT verifying (used to pick the key).
func Parse(tok string) (string, Claims, error) {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return "", Claims{}, errors.New("token: malformed")
	}
	hb, err := enc.DecodeString(parts[0])
	if err != nil {
		return "", Claims{}, errors.New("token: bad header")
	}
	var h header
	if err := json.Unmarshal(hb, &h); err != nil || h.Alg != "EdDSA" {
		return "", Claims{}, errors.New("token: unsupported algorithm")
	}
	pb, err := enc.DecodeString(parts[1])
	if err != nil {
		return "", Claims{}, errors.New("token: bad payload")
	}
	var c Claims
	if err := json.Unmarshal(pb, &c); err != nil {
		return "", Claims{}, errors.New("token: bad claims")
	}
	return h.Kid, c, nil
}

// Verify checks signature, audience and time claims with the given skew.
func Verify(tok string, pub ed25519.PublicKey, audience string, now time.Time, skew time.Duration) (Claims, error) {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return Claims{}, errors.New("token: malformed")
	}
	s, err := enc.DecodeString(parts[2])
	if err != nil || !ed25519.Verify(pub, []byte(parts[0]+"."+parts[1]), s) {
		return Claims{}, errors.New("token: signature does not verify")
	}
	_, c, err := Parse(tok)
	if err != nil {
		return c, err
	}
	n := now.Unix()
	sk := int64(skew / time.Second)
	switch {
	case c.Audience != audience:
		return c, fmt.Errorf("token: audience %q is not %q", c.Audience, audience)
	case c.Expires == 0 || n > c.Expires+sk:
		return c, errors.New("token: expired")
	case n+sk < c.NotBefore:
		return c, errors.New("token: not yet valid")
	case c.IssuedAt > n+sk:
		return c, errors.New("token: issued in the future")
	}
	return c, nil
}
