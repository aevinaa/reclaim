package peer

import (
	"crypto/ed25519"
	"github.com/libp2p/go-libp2p/core/control"
	libcrypto "github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/network"
	libpeer "github.com/libp2p/go-libp2p/core/peer"
	ma "github.com/multiformats/go-multiaddr"
)

type membershipGater struct{ allowed map[libpeer.ID]bool }

func newMembershipGater(keys map[string]ed25519.PublicKey) (*membershipGater, error) {
	g := &membershipGater{allowed: map[libpeer.ID]bool{}}
	for _, key := range keys {
		pub, err := libcrypto.UnmarshalEd25519PublicKey(key)
		if err != nil {
			return nil, err
		}
		id, err := libpeer.IDFromPublicKey(pub)
		if err != nil {
			return nil, err
		}
		g.allowed[id] = true
	}
	return g, nil
}

func (g *membershipGater) InterceptPeerDial(id libpeer.ID) bool                 { return g.allowed[id] }
func (g *membershipGater) InterceptAddrDial(id libpeer.ID, _ ma.Multiaddr) bool { return g.allowed[id] }
func (g *membershipGater) InterceptAccept(network.ConnMultiaddrs) bool          { return true }
func (g *membershipGater) InterceptSecured(_ network.Direction, id libpeer.ID, _ network.ConnMultiaddrs) bool {
	return g.allowed[id]
}
func (g *membershipGater) InterceptUpgraded(conn network.Conn) (bool, control.DisconnectReason) {
	return g.allowed[conn.RemotePeer()], 0
}
