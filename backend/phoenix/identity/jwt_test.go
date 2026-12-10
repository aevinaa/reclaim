package identity

import (
	"encoding/base64"
	phoenixcrypto "github.com/phoenixmesh/phoenixmesh/phoenix/crypto"
	"strings"
	"testing"
	"time"
)

func TestJWTVerification(t *testing.T) {
	pub, priv := phoenixcrypto.DeterministicKey("issuer")
	now := time.Now()
	c := Claims{Iss: "issuer", Sub: "workload", WorkloadID: "workload", IssuerKeyID: "issuer-1", Iat: now.Unix(), Aud: "ledger", Nbf: now.Add(-time.Second).Unix(), Exp: now.Add(time.Minute).Unix(), JTI: "1"}
	tok, err := Issue(priv, c)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = Verify(tok, pub, "ledger", now); err != nil {
		t.Fatal(err)
	}
	if _, err = Verify(tok, pub, "wrong", now); err == nil {
		t.Fatal("wrong audience accepted")
	}
	parts := strings.Split(tok, ".")
	parts[1] = parts[1] + "x"
	if _, err = Verify(strings.Join(parts, "."), pub, "ledger", now); err == nil {
		t.Fatal("tampered token accepted")
	}
}
func TestExpiredJWT(t *testing.T) {
	pub, priv := phoenixcrypto.DeterministicKey("issuer")
	now := time.Now()
	tok, _ := Issue(priv, Claims{Iss: "issuer", Sub: "workload", WorkloadID: "workload", IssuerKeyID: "issuer-1", JTI: "expired", Iat: now.Add(-time.Minute).Unix(), Aud: "ledger", Nbf: now.Add(-time.Minute).Unix(), Exp: now.Add(-time.Second).Unix()})
	if _, err := Verify(tok, pub, "ledger", now); err == nil {
		t.Fatal("expired token accepted")
	}
}

func TestRejectsSignedWrongHeaderAndIncompleteClaims(t *testing.T) {
	pub, priv := phoenixcrypto.DeterministicKey("issuer")
	now := time.Now()
	for _, test := range []string{"wrong algorithm", "wrong type", "wrong key id", "missing jti", "future iat", "missing subject"} {
		t.Run(test, func(t *testing.T) {
			c := Claims{Iss: "issuer", Sub: "workload", WorkloadID: "workload", IssuerKeyID: "key-1", JTI: "jti", Iat: now.Unix(), Nbf: now.Unix(), Exp: now.Add(time.Minute).Unix(), Aud: "ledger"}
			switch test {
			case "missing jti":
				c.JTI = ""
			case "future iat":
				c.Iat = now.Add(time.Hour).Unix()
			case "missing subject":
				c.Sub = ""
			}
			token, _ := Issue(priv, c)
			parts := strings.Split(token, ".")
			header := ""
			switch test {
			case "wrong algorithm":
				header = `{"alg":"none","typ":"JWT","kid":"key-1"}`
			case "wrong type":
				header = `{"alg":"EdDSA","typ":"OTHER","kid":"key-1"}`
			case "wrong key id":
				header = `{"alg":"EdDSA","typ":"JWT","kid":"other"}`
			}
			if header != "" {
				parts[0] = base64.RawURLEncoding.EncodeToString([]byte(header))
				body := parts[0] + "." + parts[1]
				token = body + "." + phoenixcrypto.Sign(priv, []byte(body))
			}
			if _, err := Verify(token, pub, "ledger", now); err == nil {
				t.Fatal("invalid signed credential accepted")
			}
		})
	}
}
