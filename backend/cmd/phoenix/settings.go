package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"github.com/phoenixmesh/phoenixmesh/internal/httpx"
	phoenixcrypto "github.com/phoenixmesh/phoenixmesh/phoenix/crypto"
	"github.com/phoenixmesh/phoenixmesh/phoenix/domain"
	"github.com/phoenixmesh/phoenixmesh/phoenix/membership"
	"os"
	"strconv"
)

type settings struct {
	security                    *httpx.Security
	members                     map[string]domain.Peer
	memberKeys                  map[string]ed25519.PublicKey
	peerSeed                    string
	normalPrivate, auditPrivate ed25519.PrivateKey
	normalPublic                ed25519.PublicKey
}

func loadSettings(mode string) (settings, error) {
	s := settings{}
	identity := map[string]string{"coordinator": "coordinator", "normal-iam": "normal-iam", "payment": "payment-api", "ledger": "ledger-service", "peer": env("PEER_ID", "peer-1")}[mode]
	if identity == "" {
		return s, errors.New("unknown service mode")
	}
	if env("PHOENIX_QUORUM", "3") != "3" {
		return s, errors.New("this deployment requires PHOENIX_QUORUM=3")
	}
	tlsMode := env("PHOENIX_TLS_MODE", "off")
	if tlsMode != "off" && tlsMode != "mtls" {
		return s, errors.New("PHOENIX_TLS_MODE must be off or mtls")
	}
	secure := tlsMode == "mtls"
	files := httpx.TLSFiles{Certificate: os.Getenv("PHOENIX_TLS_CERT_FILE"), Key: os.Getenv("PHOENIX_TLS_KEY_FILE"), CA: os.Getenv("PHOENIX_TLS_CA_FILE")}
	if !secure && (files.Certificate != "" || files.Key != "" || files.CA != "") {
		return s, errors.New("TLS files require PHOENIX_TLS_MODE=mtls; refusing plaintext fallback")
	}
	// The remaining protocol/attestation prerequisites cannot be enabled by a flag.
	if env("PHOENIX_DEMO", "true") != "true" {
		return s, errors.New("non-demo deployment is not implemented: audited threshold signing, hardware attestation and durable state are still required")
	}
	var err error
	s.members, s.memberKeys = membership.Demo()
	manifest := os.Getenv("PHOENIX_MEMBERSHIP_FILE")
	if secure && mode != "normal-iam" && mode != "payment" && manifest == "" {
		return s, errors.New("mTLS mode requires PHOENIX_MEMBERSHIP_FILE for this service")
	}
	if manifest != "" {
		s.members, s.memberKeys, err = membership.Load(manifest)
		if err != nil {
			return s, fmt.Errorf("membership: %w", err)
		}
	}
	s.normalPublic, s.normalPrivate = phoenixcrypto.DeterministicKey("normal-iam")
	if mode == "normal-iam" {
		s.normalPrivate, err = loadPrivate("NORMAL_IAM_PRIVATE_SEED_FILE", "normal-iam", secure)
		if err != nil {
			return s, err
		}
	}
	if mode == "ledger" {
		path := os.Getenv("NORMAL_IAM_PUBLIC_KEY_FILE")
		if secure && path == "" {
			return s, errors.New("NORMAL_IAM_PUBLIC_KEY_FILE required")
		}
		if path != "" {
			s.normalPublic, err = phoenixcrypto.ReadPublic(path)
			if err != nil {
				return s, err
			}
		}
	}
	if mode == "coordinator" {
		s.auditPrivate, err = loadPrivate("AUDIT_PRIVATE_SEED_FILE", "audit-signer", secure)
		if err != nil {
			return s, err
		}
	}
	if mode == "peer" {
		seedFile, raw := os.Getenv("PEER_PRIVATE_SEED_FILE"), os.Getenv("PEER_PRIVATE_SEED_B64")
		if seedFile != "" && raw != "" {
			return s, errors.New("configure only one peer seed source")
		}
		if secure && seedFile == "" {
			return s, errors.New("mTLS mode requires PEER_PRIVATE_SEED_FILE")
		}
		var priv ed25519.PrivateKey
		if seedFile != "" {
			priv, err = phoenixcrypto.ReadSeed(seedFile)
		} else {
			priv, err = phoenixcrypto.PrivateFromSeed(raw)
		}
		if err != nil {
			return s, errors.New("invalid peer seed configuration")
		}
		if pub, ok := s.memberKeys[identity]; !ok || !pub.Equal(priv.Public()) {
			return s, errors.New("peer seed does not match membership")
		}
		s.peerSeed = base64.RawURLEncoding.EncodeToString(priv.Seed())
	}
	if secure {
		targets := map[string]string{}
		add := func(key, fallback, id string) { targets[env(key, fallback)] = id }
		switch mode {
		case "coordinator":
			add("IAM_URL", "http://normal-iam:8080", "normal-iam")
			add("PAYMENT_URL", "http://payment-api:8080", "payment-api")
			for i := 1; i <= 5; i++ {
				id := "peer-" + strconv.Itoa(i)
				add("PEER_"+strconv.Itoa(i)+"_URL", "http://"+id+":8080", id)
			}
			if env("OPA_URL", "http://opa:8181") != "embedded" {
				add("OPA_URL", "http://opa:8181", "opa")
			}
		case "peer", "ledger":
			add("COORDINATOR_URL", "http://coordinator:8080", "coordinator")
		case "payment":
			add("IAM_URL", "http://normal-iam:8080", "normal-iam")
			add("COORDINATOR_URL", "http://coordinator:8080", "coordinator")
			add("LEDGER_URL", "http://ledger-service:8080", "ledger-service")
		}
		s.security, err = httpx.LoadSecurity(files, identity, targets)
		if err != nil {
			return s, err
		}
	}
	return s, nil
}

func loadPrivate(variable, demoLabel string, required bool) (ed25519.PrivateKey, error) {
	path := os.Getenv(variable)
	if path == "" {
		if required {
			return nil, fmt.Errorf("%s required", variable)
		}
		_, key := phoenixcrypto.DeterministicKey(demoLabel)
		return key, nil
	}
	key, err := phoenixcrypto.ReadSeed(path)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", variable, err)
	}
	return key, nil
}
