package membership

import (
	"crypto/ed25519"
	"fmt"
	phoenixcrypto "github.com/phoenixmesh/phoenixmesh/phoenix/crypto"
	"github.com/phoenixmesh/phoenixmesh/phoenix/domain"
	"time"
)

func Demo() (map[string]domain.Peer, map[string]ed25519.PublicKey) {
	public := map[string]string{
		"peer-1": "_iBCiuwNN_BrodsCWLp2VpLr6lbvGbY7igG8hD_hSZw",
		"peer-2": "QfrTB4-_L_txxlRom_9FZ90KkgI-zWIX7kWTGSTbTxQ",
		"peer-3": "Yb2q1njf6lXfx2hdjHzlKfIUQ2u8NO8b_lPMHUr1uAA",
		"peer-4": "5uKrc86GpQ_Og9Sxh-lzF5pfwF2ZOB3OFeVDAqLu9Sk",
		"peer-5": "6Dk_GND-fEF0IYKI7qhMLx8kFInBiZZL0EIENhCkLao",
	}
	peers := map[string]domain.Peer{}
	keys := map[string]ed25519.PublicKey{}
	for i := 1; i <= 5; i++ {
		id := fmt.Sprintf("peer-%d", i)
		pub, err := phoenixcrypto.DecodePublic(public[id])
		if err != nil {
			panic(err)
		}
		peers[id] = domain.Peer{ID: id, Label: fmt.Sprintf("Recovery Peer %c", 'A'+rune(i-1)), PublicKey: phoenixcrypto.EncodePublic(pub), Fingerprint: phoenixcrypto.Fingerprint(pub), Roles: []string{"WITNESS", "SIGNER"}, Status: domain.PeerOffline, RecoveryParticipant: true, LastHeartbeat: time.Time{}}
		keys[id] = pub
	}
	return peers, keys
}
