package peer

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	libp2p "github.com/libp2p/go-libp2p"
	pubsub "github.com/libp2p/go-libp2p-pubsub"
	libcrypto "github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	libpeer "github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/p2p/discovery/mdns"
	"github.com/libp2p/go-libp2p/p2p/security/noise"
	ma "github.com/multiformats/go-multiaddr"
	"github.com/phoenixmesh/phoenixmesh/phoenix/domain"
	"github.com/phoenixmesh/phoenixmesh/phoenix/membership"
	"github.com/phoenixmesh/phoenixmesh/phoenix/protocol"
)

const meshTopic = "phoenixmesh.security.v1"

type MeshStatus struct {
	PeerID        string   `json:"peer_id"`
	Libp2pPeerID  string   `json:"libp2p_peer_id"`
	Transport     string   `json:"transport"`
	ListenAddrs   []string `json:"listen_addresses"`
	VerifiedPeers []string `json:"verified_peers"`
}

type Mesh struct {
	appID  string
	host   host.Host
	topic  *pubsub.Topic
	sub    *pubsub.Subscription
	mdns   mdns.Service
	guard  *protocol.ReplayGuard
	keys   map[string]ed25519.PublicKey
	mu     sync.RWMutex
	seen   map[string]time.Time
	muted  atomic.Bool
	cancel context.CancelFunc
}

type discoveryNotifee struct {
	ctx  context.Context
	host host.Host
}

func (n *discoveryNotifee) HandlePeerFound(info libpeer.AddrInfo) {
	if info.ID == n.host.ID() {
		return
	}
	connectCtx, cancel := context.WithTimeout(n.ctx, 3*time.Second)
	defer cancel()
	_ = n.host.Connect(connectCtx, info)
}

func NewMesh(parent context.Context, appID string, priv ed25519.PrivateKey, members ...map[string]ed25519.PublicKey) (*Mesh, error) {
	_, keys := membership.Demo()
	if len(members) > 0 && members[0] != nil {
		keys = members[0]
	}
	if pub, ok := keys[appID]; !ok || !pub.Equal(priv.Public()) {
		return nil, errors.New("mesh key does not match membership")
	}
	gater, err := newMembershipGater(keys)
	if err != nil {
		return nil, err
	}
	bootstrap, err := parseBootstrap(os.Getenv("MESH_BOOTSTRAP"), gater)
	if err != nil {
		return nil, err
	}
	advertised := []ma.Multiaddr{}
	for _, address := range strings.Split(os.Getenv("MESH_ADVERTISE_ADDRS"), ",") {
		if strings.TrimSpace(address) == "" {
			continue
		}
		parsed, err := ma.NewMultiaddr(strings.TrimSpace(address))
		if err != nil {
			return nil, fmt.Errorf("invalid advertised mesh address: %w", err)
		}
		advertised = append(advertised, parsed)
	}
	ctx, cancel := context.WithCancel(parent)
	lpPriv, _, err := libcrypto.KeyPairFromStdKey(&priv)
	if err != nil {
		cancel()
		return nil, err
	}
	listenAddr := strings.TrimSpace(os.Getenv("MESH_LISTEN_ADDR"))
	if listenAddr == "" {
		listenAddr = "/ip4/0.0.0.0/tcp/0"
	}
	options := []libp2p.Option{libp2p.Identity(lpPriv), libp2p.ListenAddrStrings(listenAddr), libp2p.Security(noise.ID, noise.New), libp2p.DisableRelay(), libp2p.ConnectionGater(gater)}
	if len(advertised) > 0 {
		options = append(options, libp2p.AddrsFactory(func([]ma.Multiaddr) []ma.Multiaddr { return advertised }))
	}
	h, err := libp2p.New(options...)
	if err != nil {
		cancel()
		return nil, err
	}
	ps, err := pubsub.NewGossipSub(ctx, h)
	if err != nil {
		_ = h.Close()
		cancel()
		return nil, err
	}
	topic, err := ps.Join(meshTopic)
	if err != nil {
		_ = h.Close()
		cancel()
		return nil, err
	}
	sub, err := topic.Subscribe()
	if err != nil {
		_ = topic.Close()
		_ = h.Close()
		cancel()
		return nil, err
	}
	mdnsService := strings.TrimSpace(os.Getenv("MESH_MDNS_SERVICE"))
	if mdnsService == "" {
		mdnsService = "phoenixmesh-v1"
	}
	var service mdns.Service
	if os.Getenv("MESH_MDNS_ENABLED") != "false" {
		service = mdns.NewMdnsService(h, mdnsService, &discoveryNotifee{ctx: ctx, host: h})
		err = service.Start()
	}
	if err != nil {
		sub.Cancel()
		_ = topic.Close()
		_ = h.Close()
		cancel()
		return nil, err
	}
	m := &Mesh{appID: appID, host: h, topic: topic, sub: sub, mdns: service, guard: protocol.NewReplayGuard(45 * time.Second), keys: keys, seen: map[string]time.Time{}, cancel: cancel}
	go m.consume(ctx)
	go m.maintainBootstrapPeers(ctx, bootstrap)
	return m, nil
}

func parseBootstrap(raw string, gater *membershipGater) ([]libpeer.AddrInfo, error) {
	peers := make([]libpeer.AddrInfo, 0)
	for _, address := range strings.Split(raw, ",") {
		address = strings.TrimSpace(address)
		if address == "" {
			continue
		}
		multiaddr, err := ma.NewMultiaddr(address)
		if err != nil {
			return nil, fmt.Errorf("invalid mesh bootstrap address: %w", err)
		}
		info, err := libpeer.AddrInfoFromP2pAddr(multiaddr)
		if err != nil {
			return nil, fmt.Errorf("bootstrap requires a libp2p peer ID: %w", err)
		}
		if !gater.allowed[info.ID] {
			return nil, errors.New("bootstrap peer is not registered in membership")
		}
		peers = append(peers, *info)
	}
	return peers, nil
}

func (m *Mesh) maintainBootstrapPeers(ctx context.Context, peers []libpeer.AddrInfo) {
	if len(peers) == 0 {
		return
	}
	connect := func() {
		for _, info := range peers {
			if info.ID == m.host.ID() {
				continue
			}
			connectCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
			_ = m.host.Connect(connectCtx, info)
			cancel()
		}
	}
	connect()
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			connect()
		}
	}
}

func (m *Mesh) consume(ctx context.Context) {
	for {
		msg, err := m.sub.Next(ctx)
		if err != nil {
			return
		}
		if m.muted.Load() {
			continue
		}
		var envelope domain.SignedMessage
		if json.Unmarshal(msg.Data, &envelope) != nil {
			continue
		}
		pub, ok := m.keys[envelope.SenderPeerID]
		if !ok || envelope.SenderPeerID == m.appID {
			continue
		}
		if envelope.Type != "PEER_HELLO" && envelope.Type != "PEER_HEARTBEAT" {
			continue
		}
		if m.guard.Validate(envelope, pub, time.Now()) != nil {
			continue
		}
		m.mu.Lock()
		m.seen[envelope.SenderPeerID] = time.Now()
		m.mu.Unlock()
	}
}
func (m *Mesh) Publish(ctx context.Context, msg domain.SignedMessage) error {
	if m == nil || m.muted.Load() {
		return nil
	}
	b, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	return m.topic.Publish(ctx, b)
}
func (m *Mesh) SetMuted(v bool) {
	if m != nil {
		m.muted.Store(v)
	}
}
func (m *Mesh) Status() MeshStatus {
	if m == nil {
		return MeshStatus{Transport: "not-started"}
	}
	now := time.Now()
	m.mu.Lock()
	verified := []string{}
	for id, t := range m.seen {
		if now.Sub(t) < 8*time.Second {
			verified = append(verified, id)
		} else {
			delete(m.seen, id)
		}
	}
	m.mu.Unlock()
	sort.Strings(verified)
	addrs := make([]string, 0, len(m.host.Addrs()))
	for _, a := range m.host.Addrs() {
		addrs = append(addrs, a.String()+"/p2p/"+m.host.ID().String())
	}
	transport := "libp2p/noise+gossipsub+static"
	if m.mdns != nil {
		transport += "+mdns"
	}
	return MeshStatus{PeerID: m.appID, Libp2pPeerID: m.host.ID().String(), Transport: transport, ListenAddrs: addrs, VerifiedPeers: verified}
}
func (m *Mesh) Close() {
	if m == nil {
		return
	}
	m.cancel()
	if m.mdns != nil {
		_ = m.mdns.Close()
	}
	m.sub.Cancel()
	_ = m.topic.Close()
	_ = m.host.Close()
}
