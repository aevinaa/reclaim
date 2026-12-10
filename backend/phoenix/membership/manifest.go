package membership

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	phoenixcrypto "github.com/phoenixmesh/phoenixmesh/phoenix/crypto"
	"github.com/phoenixmesh/phoenixmesh/phoenix/domain"
	"io"
	"os"
)

// Manifest is a pre-provisioned trust root, never learned from peer discovery.
type Manifest struct {
	Version int     `json:"version"`
	Peers   []Entry `json:"peers"`
}
type Entry struct {
	ID        string `json:"id"`
	Label     string `json:"label"`
	PublicKey string `json:"public_key"`
}

func Load(path string) (map[string]domain.Peer, map[string]ed25519.PublicKey, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	decoder := json.NewDecoder(io.LimitReader(f, 64<<10))
	decoder.DisallowUnknownFields()
	var manifest Manifest
	if err := decoder.Decode(&manifest); err != nil {
		return nil, nil, err
	}
	if decoder.Decode(new(any)) != io.EOF {
		return nil, nil, errors.New("manifest must contain one JSON object")
	}
	if manifest.Version != 1 || len(manifest.Peers) != 5 {
		return nil, nil, errors.New("version 1 manifest requires exactly five peers")
	}
	peers := map[string]domain.Peer{}
	keys := map[string]ed25519.PublicKey{}
	seen := map[string]bool{}
	for _, entry := range manifest.Peers {
		pub, err := phoenixcrypto.DecodePublic(entry.PublicKey)
		if err != nil {
			return nil, nil, fmt.Errorf("peer %s: %w", entry.ID, err)
		}
		if _, ok := keys[entry.ID]; ok || seen[string(pub)] {
			return nil, nil, errors.New("duplicate peer ID or public key")
		}
		seen[string(pub)] = true
		keys[entry.ID] = pub
		peers[entry.ID] = domain.Peer{ID: entry.ID, Label: entry.Label, PublicKey: entry.PublicKey, Fingerprint: phoenixcrypto.Fingerprint(pub), Roles: []string{"WITNESS", "SIGNER"}, Status: domain.PeerOffline, RecoveryParticipant: true}
	}
	for i := 1; i <= 5; i++ {
		if _, ok := keys[fmt.Sprintf("peer-%d", i)]; !ok {
			return nil, nil, errors.New("manifest requires peer-1 through peer-5")
		}
	}
	return peers, keys, nil
}
