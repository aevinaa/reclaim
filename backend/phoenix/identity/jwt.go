package identity

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"

	phoenixcrypto "github.com/phoenixmesh/phoenixmesh/phoenix/crypto"
)

type Claims struct {
	Iss         string   `json:"iss"`
	Sub         string   `json:"sub"`
	Aud         string   `json:"aud"`
	Iat         int64    `json:"iat"`
	Nbf         int64    `json:"nbf"`
	Exp         int64    `json:"exp"`
	JTI         string   `json:"jti"`
	EpochID     string   `json:"epoch_id,omitempty"`
	IncidentID  string   `json:"incident_id,omitempty"`
	WorkloadID  string   `json:"workload_id"`
	CapsuleHash string   `json:"capsule_hash,omitempty"`
	Permissions []string `json:"permissions"`
	IssuerKeyID string   `json:"issuer_key_id"`
}

func Issue(priv ed25519.PrivateKey, c Claims) (string, error) {
	h, _ := json.Marshal(map[string]string{"alg": "EdDSA", "typ": "JWT", "kid": c.IssuerKeyID})
	p, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	enc := base64.RawURLEncoding
	body := enc.EncodeToString(h) + "." + enc.EncodeToString(p)
	return body + "." + phoenixcrypto.Sign(priv, []byte(body)), nil
}
func Verify(token string, pub ed25519.PublicKey, audience string, now time.Time) (Claims, error) {
	var c Claims
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return c, errors.New("malformed token")
	}
	if !phoenixcrypto.Verify(pub, []byte(parts[0]+"."+parts[1]), parts[2]) {
		return c, errors.New("invalid token signature")
	}
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return c, errors.New("invalid JWT header")
	}
	var header struct {
		Alg string `json:"alg"`
		Typ string `json:"typ"`
		Kid string `json:"kid"`
	}
	if json.Unmarshal(headerBytes, &header) != nil || header.Alg != "EdDSA" || header.Typ != "JWT" {
		return c, errors.New("unsupported JWT header")
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return c, err
	}
	if err = json.Unmarshal(b, &c); err != nil {
		return c, err
	}
	n := now.Unix()
	if c.Iss == "" || c.Sub == "" || c.JTI == "" || c.WorkloadID == "" || c.IssuerKeyID == "" || header.Kid != c.IssuerKeyID || c.Iat <= 0 || c.Iat > n || c.Exp <= c.Iat || c.Nbf >= c.Exp {
		return c, errors.New("invalid credential claims")
	}
	if n < c.Nbf {
		return c, errors.New("token not yet valid")
	}
	if n >= c.Exp {
		return c, errors.New("token expired")
	}
	if c.Aud != audience {
		return c, errors.New("wrong audience")
	}
	return c, nil
}
