package ledger

import (
	"crypto/ed25519"
	"encoding/json"
	phoenixcrypto "github.com/phoenixmesh/phoenixmesh/phoenix/crypto"
	"github.com/phoenixmesh/phoenixmesh/phoenix/domain"
	"github.com/phoenixmesh/phoenixmesh/phoenix/identity"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestLedgerIndependentlyEnforcesSignedAuthorization(t *testing.T) {
	for _, test := range []string{"valid", "zero outer threshold", "lower signed threshold", "two signatures", "extended outer expiry", "expired signed authorization", "wrong incident", "long token", "token after epoch", "wrong issuer", "excess permission", "future issued", "unknown signer", "witness signatures", "legacy raw signatures", "two votes and one witness", "lifetime exactly 10 minutes", "lifetime over 10 minutes", "missing trust snapshot", "non-canonical trust snapshot", "trust snapshot mismatch", "non-canonical epoch id"} {
		t.Run(test, func(t *testing.T) {
			now := time.Now().UTC().Truncate(time.Second)
			pub, private, _ := phoenixcrypto.NewKey()
			snapshot := phoenixcrypto.Hash([]byte("capsule-1"))
			members := map[string]ed25519.PublicKey{}
			privates := map[string]ed25519.PrivateKey{}
			for _, id := range []string{"a", "b", "c"} {
				members[id], privates[id], _ = phoenixcrypto.NewKey()
			}
			auth := domain.EpochAuthorization{EpochID: "PHX-EPOCH001", IncidentID: "INC-EPOCH001", CreatedAt: now.Add(-time.Second), ExpiresAt: now.Add(time.Minute), Threshold: 3, AuthorizedWorkloads: []string{"payment-api"}, AuthorizedResources: []string{"ledger-service"}, MaximumCredentialTTL: 30, TrustSnapshotHash: snapshot, EphemeralIssuerPublicKey: phoenixcrypto.EncodePublic(pub)}
			claims := identity.Claims{Iss: "spiffe://phoenix.local/recovery/PHX-EPOCH001", Sub: "spiffe://phoenix.local/recovery/PHX-EPOCH001/payment-api", Aud: "ledger-service", Iat: now.Unix(), Nbf: now.Unix(), Exp: now.Add(20 * time.Second).Unix(), JTI: "token-1", EpochID: "PHX-EPOCH001", IncidentID: "INC-EPOCH001", WorkloadID: "payment-api", CapsuleHash: snapshot, Permissions: []string{"ledger:write"}, IssuerKeyID: "epoch-PHX-EPOCH001"}
			threshold := 3
			outerExpiry := auth.ExpiresAt
			switch test {
			case "zero outer threshold":
				threshold = 0
			case "lower signed threshold":
				auth.Threshold = 1
			case "extended outer expiry":
				outerExpiry = outerExpiry.Add(time.Hour)
			case "expired signed authorization":
				auth.ExpiresAt = now.Add(-time.Second)
				outerExpiry = now.Add(time.Hour)
			case "wrong incident":
				claims.IncidentID = "other"
			case "long token":
				claims.Exp = now.Add(40 * time.Second).Unix()
			case "token after epoch":
				auth.ExpiresAt = now.Add(10 * time.Second)
				outerExpiry = auth.ExpiresAt
			case "wrong issuer":
				claims.Iss = "other"
			case "excess permission":
				claims.Permissions = []string{"ledger:write", "iam:admin"}
			case "lifetime exactly 10 minutes":
				auth.ExpiresAt = auth.CreatedAt.Add(10 * time.Minute)
				outerExpiry = auth.ExpiresAt
			case "lifetime over 10 minutes":
				// Signed by the full quorum, but longer than any epoch may live.
				auth.ExpiresAt = auth.CreatedAt.Add(10*time.Minute + time.Second)
				outerExpiry = auth.ExpiresAt
			case "missing trust snapshot":
				auth.TrustSnapshotHash = ""
				claims.CapsuleHash = ""
			case "non-canonical trust snapshot":
				auth.TrustSnapshotHash = "capsule-1"
				claims.CapsuleHash = "capsule-1"
			case "trust snapshot mismatch":
				claims.CapsuleHash = phoenixcrypto.Hash([]byte("some other capsule"))
			case "non-canonical epoch id":
				auth.EpochID = "epoch-1"
				claims.EpochID = "epoch-1"
				claims.Iss = "spiffe://phoenix.local/recovery/epoch-1"
				claims.Sub = claims.Iss + "/payment-api"
				claims.IssuerKeyID = "epoch-epoch-1"
			case "future issued":
				claims.Iat = now.Add(time.Minute).Unix()
			}
			bytes, _ := json.Marshal(auth)
			hash := phoenixcrypto.Hash(bytes)
			signatures := map[string]string{}
			for id, priv := range privates {
				// Correct recovery-authorization signatures are epoch-vote-domain.
				sig, err := phoenixcrypto.SignDomain(priv, phoenixcrypto.DomainEpochVote, hash)
				switch {
				case test == "witness signatures", test == "two votes and one witness" && id == "c":
					// Same key, same hash, capsule-witness purpose.
					sig, err = phoenixcrypto.SignDomain(priv, phoenixcrypto.DomainCapsuleWitness, hash)
				case test == "legacy raw signatures":
					sig = phoenixcrypto.Sign(priv, []byte(hash))
				}
				if err != nil {
					t.Fatal(err)
				}
				signatures[id] = sig
			}
			if test == "two signatures" {
				delete(signatures, "c")
			}
			if test == "unknown signer" {
				signatures["unknown"] = signatures["c"]
				delete(signatures, "c")
			}
			if test == "zero outer threshold" {
				signatures = map[string]string{}
			}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				json.NewEncoder(w).Encode(map[string]any{"epoch_id": auth.EpochID, "status": "ACTIVE", "public_key": auth.EphemeralIssuerPublicKey, "revocation_state": "NONE", "expires_at": outerExpiry, "threshold": threshold, "signatures": signatures, "authorization_hash": hash, "authorization": auth})
			}))
			defer server.Close()
			ledger := New(server.URL, "", Config{MemberKeys: members})
			token, err := identity.Issue(private, claims)
			if err != nil {
				t.Fatal(err)
			}
			_, err = ledger.verify(token)
			valid := test == "valid" || test == "lifetime exactly 10 minutes"
			if valid && err != nil {
				t.Fatal(err)
			}
			if !valid && err == nil {
				t.Fatal("invalid authorization accepted")
			}
		})
	}
}
