package main

import "testing"

func TestSettingsFailClosed(t *testing.T) {
	for _, test := range []struct{ name, key, value, mode string }{
		{"threshold downgrade", "PHOENIX_QUORUM", "1", "coordinator"},
		{"bad threshold", "PHOENIX_QUORUM", "garbage", "coordinator"},
		{"unknown TLS mode", "PHOENIX_TLS_MODE", "tls", "coordinator"},
		{"TLS disabled with files", "PHOENIX_TLS_CERT_FILE", "cert.pem", "coordinator"},
		{"missing secure configuration", "PHOENIX_TLS_MODE", "mtls", "coordinator"},
		{"missing manifest", "PHOENIX_MEMBERSHIP_FILE", "does-not-exist.json", "coordinator"},
		{"missing seed", "PEER_PRIVATE_SEED_B64", "", "peer"},
		{"production unsupported", "PHOENIX_DEMO", "false", "coordinator"},
	} {
		t.Run(test.name, func(t *testing.T) {
			for _, key := range []string{"PHOENIX_QUORUM", "PHOENIX_TLS_MODE", "PHOENIX_TLS_CERT_FILE", "PHOENIX_TLS_KEY_FILE", "PHOENIX_TLS_CA_FILE", "PHOENIX_DEMO", "PHOENIX_MEMBERSHIP_FILE", "PEER_PRIVATE_SEED_FILE", "PEER_PRIVATE_SEED_B64", "AUDIT_PRIVATE_SEED_FILE"} {
				t.Setenv(key, "")
			}
			t.Setenv(test.key, test.value)
			if _, err := loadSettings(test.mode); err == nil {
				t.Fatal("invalid configuration accepted")
			}
		})
	}
}
