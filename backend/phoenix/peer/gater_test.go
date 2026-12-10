package peer

import (
	"context"
	"crypto/ed25519"
	libp2p "github.com/libp2p/go-libp2p"
	libcrypto "github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/p2p/security/noise"
	phoenixcrypto "github.com/phoenixmesh/phoenixmesh/phoenix/crypto"
	"testing"
	"time"
)

func TestRegisteredMeshRejectsUnknownNoisePeer(t *testing.T) {
	t.Setenv("MESH_LISTEN_ADDR", "/ip4/127.0.0.1/tcp/0")
	t.Setenv("MESH_MDNS_ENABLED", "false")
	t.Setenv("MESH_BOOTSTRAP", "")
	t.Setenv("MESH_ADVERTISE_ADDRS", "")
	pub, private, _ := phoenixcrypto.NewKey()
	keys := map[string]ed25519.PublicKey{"peer-1": pub}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	mesh, err := NewMesh(ctx, "peer-1", private, keys)
	if err != nil {
		t.Fatal(err)
	}
	defer mesh.Close()
	_, unknownPrivate, _ := phoenixcrypto.NewKey()
	lpPrivate, _, err := libcrypto.KeyPairFromStdKey(&unknownPrivate)
	if err != nil {
		t.Fatal(err)
	}
	unknown, err := libp2p.New(libp2p.Identity(lpPrivate), libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"), libp2p.Security(noise.ID, noise.New))
	if err != nil {
		t.Fatal(err)
	}
	defer unknown.Close()
	if err := mesh.host.Connect(ctx, unknown.Peerstore().PeerInfo(unknown.ID())); err == nil {
		t.Fatal("outbound unknown peer accepted")
	}
	// The dialer can finish Noise before the remote post-handshake gater closes
	// the connection. Assert that no connection survives on either side.
	_ = unknown.Connect(ctx, mesh.host.Peerstore().PeerInfo(mesh.host.ID()))
	deadline := time.Now().Add(2 * time.Second)
	for len(unknown.Network().ConnsToPeer(mesh.host.ID())) != 0 || len(mesh.host.Network().ConnsToPeer(unknown.ID())) != 0 {
		if time.Now().After(deadline) {
			t.Fatal("unknown peer connection survived admission gate")
		}
		time.Sleep(10 * time.Millisecond)
	}
	for _, raw := range []string{"not-a-multiaddress", "/ip4/127.0.0.1/tcp/9000", "/ip4/127.0.0.1/tcp/9000/p2p/" + unknown.ID().String()} {
		t.Setenv("MESH_BOOTSTRAP", raw)
		unexpected, err := NewMesh(ctx, "peer-1", private, keys)
		if err == nil {
			unexpected.Close()
			t.Fatal("invalid or unregistered bootstrap accepted")
		}
	}
}
