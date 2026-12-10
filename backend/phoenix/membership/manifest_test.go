package membership

import (
	"encoding/json"
	"fmt"
	phoenixcrypto "github.com/phoenixmesh/phoenixmesh/phoenix/crypto"
	"os"
	"path/filepath"
	"testing"
)

func TestManifestValidation(t *testing.T) {
	for _, name := range []string{"valid", "duplicate id", "duplicate key", "missing peer", "wrong id", "bad key", "trailing JSON", "wrong version", "unknown field"} {
		t.Run(name, func(t *testing.T) {
			m := Manifest{Version: 1}
			for i := 1; i <= 5; i++ {
				pub, _, _ := phoenixcrypto.NewKey()
				m.Peers = append(m.Peers, Entry{ID: fmt.Sprintf("peer-%d", i), PublicKey: phoenixcrypto.EncodePublic(pub)})
			}
			switch name {
			case "duplicate id":
				m.Peers[1].ID = m.Peers[0].ID
			case "duplicate key":
				m.Peers[1].PublicKey = m.Peers[0].PublicKey
			case "missing peer":
				m.Peers = m.Peers[:4]
			case "wrong id":
				m.Peers[0].ID = "outsider"
			case "bad key":
				m.Peers[0].PublicKey = "invalid"
			case "wrong version":
				m.Version = 2
			}
			data, _ := json.Marshal(m)
			if name == "trailing JSON" {
				data = append(data, []byte(` {}`)...)
			}
			if name == "unknown field" {
				data = append([]byte(`{"unknown":true,`), data[1:]...)
			}
			path := filepath.Join(t.TempDir(), "members.json")
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
			_, keys, err := Load(path)
			if name == "valid" {
				if err != nil || len(keys) != 5 {
					t.Fatalf("valid manifest: %v", err)
				}
			} else if err == nil {
				t.Fatal("invalid manifest accepted")
			}
		})
	}
}
