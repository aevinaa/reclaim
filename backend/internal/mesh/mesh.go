// Package mesh is the libp2p transport for peer gossip: libp2p + Noise +
// GossipSub with a membership connection gater (ARCHITECTURE_V2 §8). Messages
// are internal/gossip envelopes; signature, membership, time-window, nonce and
// seq checks are applied by the receiving peer.
//
// Real dependencies: github.com/libp2p/go-libp2p, github.com/libp2p/go-libp2p-pubsub,
// github.com/multiformats/go-multiaddr (versions pinned in go.mod).
package mesh

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	libp2p "github.com/libp2p/go-libp2p"
	pubsub "github.com/libp2p/go-libp2p-pubsub"
	"github.com/libp2p/go-libp2p/core/control"
	libcrypto "github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	libpeer "github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/p2p/security/noise"
	ma "github.com/multiformats/go-multiaddr"

	"github.com/phoenixmesh/phoenixmesh/internal/ea"
	"github.com/phoenixmesh/phoenixmesh/internal/gossip"
	"github.com/phoenixmesh/phoenixmesh/internal/sig"
)

const Topic = "reclaim/v2/recovery"

// Libp2pID derives the libp2p peer ID from an Ed25519 identity key.
func Libp2pID(pub ed25519.PublicKey) (string, error) {
	lp, err := libcrypto.UnmarshalEd25519PublicKey(pub)
	if err != nil {
		return "", err
	}
	id, err := libpeer.IDFromPublicKey(lp)
	if err != nil {
		return "", err
	}
	return id.String(), nil
}

type Config struct {
	PeerID     string
	Key        ed25519.PrivateKey
	Bundle     func() *ea.Bundle
	ListenAddr string            // e.g. /ip4/0.0.0.0/tcp/4001
	Bootstrap  map[string]string // peer id -> multiaddr without /p2p
	// AdvertiseNone hides direct listen addresses from identify, so that in the
	// local profile peers only dial each other through reclaim relay (real TCP faults).
	AdvertiseNone bool
	Deliver       func(data []byte)
}

type Mesh struct {
	cfg    Config
	host   host.Host
	topic  *pubsub.Topic
	sub    *pubsub.Subscription
	cancel context.CancelFunc
	mu     sync.Mutex
	muted  bool
}

var _ gossip.Transport = (*Mesh)(nil)

type gater struct {
	mu      sync.RWMutex
	allowed map[libpeer.ID]bool
}

func (g *gater) ok(id libpeer.ID) bool                                { g.mu.RLock(); defer g.mu.RUnlock(); return g.allowed[id] }
func (g *gater) InterceptPeerDial(id libpeer.ID) bool                 { return g.ok(id) }
func (g *gater) InterceptAddrDial(id libpeer.ID, _ ma.Multiaddr) bool { return g.ok(id) }
func (g *gater) InterceptAccept(network.ConnMultiaddrs) bool          { return true }
func (g *gater) InterceptSecured(_ network.Direction, id libpeer.ID, _ network.ConnMultiaddrs) bool {
	return g.ok(id)
}
func (g *gater) InterceptUpgraded(c network.Conn) (bool, control.DisconnectReason) {
	return g.ok(c.RemotePeer()), 0
}

// refresh admits only ACTIVE manifest peers (membership gater, SP8).
func (g *gater) refresh(m ea.Manifest) {
	allowed := map[libpeer.ID]bool{}
	for _, p := range m.Peers {
		if p.Status != ea.StatusActive {
			continue
		}
		if id, err := libpeer.Decode(p.Libp2pID); err == nil {
			allowed[id] = true
		}
	}
	g.mu.Lock()
	g.allowed = allowed
	g.mu.Unlock()
}

// Start joins the mesh.
func Start(parent context.Context, cfg Config) (*Mesh, error) {
	b := cfg.Bundle()
	self, ok := b.Manifest.Peer(cfg.PeerID)
	if !ok {
		return nil, fmt.Errorf("mesh: %s not in manifest", cfg.PeerID)
	}
	if pub, err := sig.DecodePublic(self.PublicKey); err != nil || !pub.Equal(cfg.Key.Public()) {
		return nil, errors.New("mesh: identity key does not match the manifest")
	}
	g := &gater{}
	g.refresh(b.Manifest)
	lpPriv, _, err := libcrypto.KeyPairFromStdKey(&cfg.Key)
	if err != nil {
		return nil, err
	}
	opts := []libp2p.Option{libp2p.Identity(lpPriv), libp2p.ListenAddrStrings(cfg.ListenAddr), libp2p.Security(noise.ID, noise.New),
		libp2p.DisableRelay(), libp2p.ConnectionGater(g)}
	if cfg.AdvertiseNone {
		opts = append(opts, libp2p.AddrsFactory(func([]ma.Multiaddr) []ma.Multiaddr { return nil }))
	}
	h, err := libp2p.New(opts...)
	if err != nil {
		return nil, err
	}
	if lid := h.ID().String(); lid != self.Libp2pID {
		_ = h.Close()
		return nil, fmt.Errorf("mesh: libp2p id %s does not match manifest %s", lid, self.Libp2pID)
	}
	ctx, cancel := context.WithCancel(parent)
	ps, err := pubsub.NewGossipSub(ctx, h)
	if err != nil {
		cancel()
		_ = h.Close()
		return nil, err
	}
	topic, err := ps.Join(Topic)
	if err != nil {
		cancel()
		_ = h.Close()
		return nil, err
	}
	sub, err := topic.Subscribe()
	if err != nil {
		cancel()
		_ = topic.Close()
		_ = h.Close()
		return nil, err
	}
	m := &Mesh{cfg: cfg, host: h, topic: topic, sub: sub, cancel: cancel}
	go m.consume(ctx)
	go m.dialLoop(ctx, g)
	return m, nil
}

func (m *Mesh) bootstrap() []libpeer.AddrInfo {
	b := m.cfg.Bundle()
	var out []libpeer.AddrInfo
	for id, addr := range m.cfg.Bootstrap {
		if id == m.cfg.PeerID {
			continue
		}
		p, ok := b.Manifest.Peer(id)
		if !ok || p.Status != ea.StatusActive {
			continue
		}
		full, err := ma.NewMultiaddr(strings.TrimSuffix(addr, "/") + "/p2p/" + p.Libp2pID)
		if err != nil {
			continue
		}
		info, err := libpeer.AddrInfoFromP2pAddr(full)
		if err != nil {
			continue
		}
		out = append(out, *info)
	}
	return out
}

func (m *Mesh) dialLoop(ctx context.Context, g *gater) {
	t := time.NewTicker(3 * time.Second)
	defer t.Stop()
	for {
		g.refresh(m.cfg.Bundle().Manifest)
		for _, info := range m.bootstrap() {
			if m.host.Network().Connectedness(info.ID) == network.Connected {
				continue
			}
			c, cancel := context.WithTimeout(ctx, 2*time.Second)
			_ = m.host.Connect(c, info)
			cancel()
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (m *Mesh) consume(ctx context.Context) {
	for {
		msg, err := m.sub.Next(ctx)
		if err != nil {
			return
		}
		m.mu.Lock()
		muted := m.muted
		m.mu.Unlock()
		if muted || len(msg.Data) > gossip.MaxMessage {
			continue
		}
		m.cfg.Deliver(msg.Data)
	}
}

// Publish broadcasts an already-signed envelope.
func (m *Mesh) Publish(data []byte) error {
	m.mu.Lock()
	muted := m.muted
	m.mu.Unlock()
	if muted {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return m.topic.Publish(ctx, data)
}

// SetMuted drops all gossip in both directions (lab-only "peer offline" input).
func (m *Mesh) SetMuted(v bool) { m.mu.Lock(); m.muted = v; m.mu.Unlock() }

func (m *Mesh) Close() {
	m.cancel()
	m.sub.Cancel()
	_ = m.topic.Close()
	_ = m.host.Close()
}
