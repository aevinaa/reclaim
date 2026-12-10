package peer

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"testing"
	"time"

	phoenixcrypto "github.com/phoenixmesh/phoenixmesh/phoenix/crypto"
	"github.com/phoenixmesh/phoenixmesh/phoenix/protocol"
)

func TestRealLibp2pMeshExchangesVerifiedHeartbeats(t *testing.T) {
	t.Setenv("MESH_LISTEN_ADDR", "/ip4/127.0.0.1/tcp/0")
	t.Setenv("MESH_BOOTSTRAP", "")
	t.Setenv("MESH_MDNS_SERVICE", fmt.Sprintf("phoenixmesh-test-%d", time.Now().UnixNano()))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	seeds := []string{
		"zjPGJV_-bBTE1wymZYSDdnxRmQu5p2Rtgv4VzWImvYQ",
		"017E1LFgoFXPaBlBvJi7uJ324Orp_kIXJpD6z1395Ms",
		"PJr_bVnAvcbZbLa9t2122YKa99gkGIIwLKaZ3CxQnEU",
	}
	meshes := make([]*Mesh, 0, len(seeds))
	privateKeys := make([]ed25519.PrivateKey, 0, len(seeds))
	for i, seed := range seeds {
		privateKey, err := phoenixcrypto.PrivateFromSeed(seed)
		if err != nil {
			t.Fatal(err)
		}
		mesh, err := NewMesh(ctx, fmt.Sprintf("peer-%d", i+1), privateKey)
		if err != nil {
			t.Fatal(err)
		}
		meshes = append(meshes, mesh)
		privateKeys = append(privateKeys, privateKey)
	}
	defer func() {
		for _, mesh := range meshes {
			mesh.Close()
		}
	}()

	for i, source := range meshes {
		for j, target := range meshes {
			if i == j {
				continue
			}
			connectCtx, stop := context.WithTimeout(ctx, 3*time.Second)
			err := source.host.Connect(connectCtx, target.host.Peerstore().PeerInfo(target.host.ID()))
			stop()
			if err != nil {
				t.Fatalf("connect node %d to %d: %v", i, j, err)
			}
			for _, conn := range source.host.Network().ConnsToPeer(target.host.ID()) {
				if conn.ConnState().Security != "/noise" {
					t.Fatalf("unexpected negotiated security: %s", conn.ConnState().Security)
				}
			}
		}
	}

	deadline := time.Now().Add(10 * time.Second)
	sequence := uint64(1)
	for time.Now().Before(deadline) {
		for i, mesh := range meshes {
			message, err := protocol.New("PEER_HEARTBEAT", fmt.Sprintf("peer-%d", i+1), "", "", sequence, map[string]string{"integrity": "OK"}, privateKeys[i], time.Now())
			if err != nil {
				t.Fatal(err)
			}
			if err = mesh.Publish(ctx, message); err != nil {
				t.Fatal(err)
			}
		}
		sequence++
		time.Sleep(250 * time.Millisecond)

		complete := true
		for i, mesh := range meshes {
			seen := map[string]bool{}
			for _, id := range mesh.Status().VerifiedPeers {
				seen[id] = true
			}
			for j := range meshes {
				if i != j && !seen[fmt.Sprintf("peer-%d", j+1)] {
					complete = false
					break
				}
			}
			if !complete {
				complete = false
				break
			}
		}
		if complete {
			return
		}
	}
	for _, mesh := range meshes {
		t.Logf("%s saw %v", mesh.appID, mesh.Status().VerifiedPeers)
	}
	t.Fatal("verified heartbeats did not traverse the encrypted GossipSub mesh")
}
