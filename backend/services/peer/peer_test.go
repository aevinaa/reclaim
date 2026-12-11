package peer

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/phoenixmesh/phoenixmesh/internal/proto"
	"github.com/phoenixmesh/phoenixmesh/internal/testenv"
)

// bus is an in-memory gossip transport. Envelopes are delivered asynchronously
// and verified by the receiving peer exactly as over libp2p.
type bus struct {
	mu    sync.Mutex
	peers map[string]*Peer
}

type port struct {
	b     *bus
	id    string
	muted bool
}

func (p *port) Publish(d []byte) error {
	if p.muted {
		return nil
	}
	p.b.mu.Lock()
	defer p.b.mu.Unlock()
	for id, x := range p.b.peers {
		if id != p.id {
			go x.Deliver(append([]byte(nil), d...))
		}
	}
	return nil
}
func (p *port) SetMuted(v bool) { p.muted = v }

type cluster struct {
	env   *testenv.Env
	bus   *bus
	peers map[string]*Peer
	dirs  map[string]string
}

func newPeer(t *testing.T, c *cluster, id string, lab bool) *Peer {
	p, err := New(Options{ID: id, Key: c.env.PeerKeys[id], Bundle: c.env.Get, StateDir: c.dirs[id], Transport: &port{b: c.bus, id: id},
		Allow: func(string, any) bool { return true }, Settle: 100 * time.Millisecond, Lab: lab})
	if err != nil {
		t.Fatal(err)
	}
	c.bus.mu.Lock()
	c.bus.peers[id] = p
	c.bus.mu.Unlock()
	c.peers[id] = p
	return p
}

func newCluster(t *testing.T) *cluster {
	c := &cluster{env: testenv.New(t), bus: &bus{peers: map[string]*Peer{}}, peers: map[string]*Peer{}, dirs: map[string]string{}}
	root := t.TempDir()
	for i := 1; i <= 5; i++ {
		id := fmt.Sprintf("peer-%d", i)
		c.dirs[id] = filepath.Join(root, id)
		newPeer(t, c, id, true)
		if _, err := c.peers[id].Witness(c.env.Capsule.CapsuleHash); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		for _, p := range c.peers {
			p.Close()
		}
	})
	return c
}

func eventually(t *testing.T, what string, f func() bool) {
	t.Helper()
	for i := 0; i < 100; i++ {
		if f() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for: %s", what)
}

func nonce() string { b := make([]byte, 16); _, _ = rand.Read(b); return hex.EncodeToString(b) }

func TestQuorumVotingAndRule2(t *testing.T) {
	c := newCluster(t)
	ctx := context.Background()
	prop, _ := c.env.Proposal(t, time.Now().UTC().Truncate(time.Second), "EPOCH-A")
	var wg sync.WaitGroup
	votes := make(chan proto.SignedVote, 5)
	for _, p := range c.peers {
		wg.Add(1)
		go func(p *Peer) {
			defer wg.Done()
			v, err := p.Propose(ctx, prop)
			if err != nil {
				t.Errorf("%s refused a valid proposal: %v", p.o.ID, err)
				return
			}
			votes <- v
		}(p)
	}
	wg.Wait()
	close(votes)
	if len(votes) != 5 {
		t.Fatalf("got %d votes", len(votes))
	}
	// A second, different authorization for the same epoch is refused by honest peers (rule 2).
	alt := prop
	alt.Authorization.Variant = "conflicting"
	if _, err := c.peers["peer-1"].Propose(ctx, alt); err == nil {
		t.Fatal("honest peer signed a conflicting authorization")
	}
	// An unapproved proposal (approval by the initiator) is refused.
	bad := prop
	bad.Authorization.EpochID = "EPOCH-B"
	bad.Approval.Payload.Approver = "alice"
	if _, err := c.peers["peer-2"].Propose(ctx, bad); err == nil {
		t.Fatal("peer signed without a valid two-person approval")
	}
}

// Without the lab build tag the Byzantine flag is refused (F4).
func TestByzantineRefusedWithoutLabBuild(t *testing.T) {
	if ByzantineCompiledIn {
		t.Skip("lab build")
	}
	c := newCluster(t)
	if err := c.peers["peer-2"].Lab("byzantine"); err == nil {
		t.Fatal("byzantine flag accepted in a non-lab build")
	}
}

func TestRevocationPropagatesAndStatus(t *testing.T) {
	c := newCluster(t)
	ctx := context.Background()
	prop, _ := c.env.Proposal(t, time.Now().UTC().Truncate(time.Second), "EPOCH-R")
	for _, p := range c.peers {
		if _, err := p.Propose(ctx, prop); err != nil {
			t.Fatal(err)
		}
	}
	h := prop.Authorization.Hash()
	n := nonce() + nonce()
	s, _ := c.peers["peer-5"].Status(proto.StatusRequest{EpochID: "EPOCH-R", AuthorizationHash: h, Nonce: n})
	if s.Statement.State != proto.StateLive || s.Statement.Nonce != n {
		t.Fatalf("expected LIVE bound to nonce, got %+v", s.Statement)
	}
	er := c.env.OperatorER(t, prop.Authorization, "bob")
	ack, err := c.peers["peer-1"].PushRevocation(proto.TrustPush{ER: &er})
	if err != nil {
		t.Fatal(err)
	}
	if a, ok := ack.(proto.SignedAck); !ok || a.Ack.PeerID != "peer-1" {
		t.Fatalf("no signed ack: %#v", ack)
	}
	for _, id := range []string{"peer-2", "peer-3", "peer-4", "peer-5"} {
		p := c.peers[id]
		eventually(t, id+" stores the revocation via gossip", func() bool {
			s, _ := p.Status(proto.StatusRequest{EpochID: "EPOCH-R", AuthorizationHash: h, Nonce: nonce() + nonce()})
			return s.Statement.State == proto.StateRevoked && len(s.Statement.Revocations) == 1
		})
	}
	if _, err := c.peers["peer-3"].Status(proto.StatusRequest{Nonce: "short"}); err == nil {
		t.Fatal("short nonce accepted")
	}
}

func TestRestartKeepsVoteAndRefusesConflict(t *testing.T) {
	c := newCluster(t)
	ctx := context.Background()
	prop, _ := c.env.Proposal(t, time.Now().UTC().Truncate(time.Second), "EPOCH-P")
	v1, err := c.peers["peer-3"].Propose(ctx, prop)
	if err != nil {
		t.Fatal(err)
	}
	c.peers["peer-3"].Close()
	p := newPeer(t, c, "peer-3", true)
	v2, err := p.Propose(ctx, prop)
	if err != nil || v2.Signature != v1.Signature {
		t.Fatalf("vote not re-sent identically after restart: %v", err)
	}
	other, _ := c.env.Proposal(t, time.Now().UTC().Truncate(time.Second), "EPOCH-Q")
	if _, err := p.Propose(ctx, other); err == nil {
		t.Fatal("restarted peer signed an overlapping authorization (rule 1)")
	}
}

func TestLabOfflineRefuses(t *testing.T) {
	c := newCluster(t)
	_ = c.peers["peer-5"].Lab("offline")
	if _, err := c.peers["peer-5"].Challenge(nonce()); err == nil {
		t.Fatal("offline peer answered a challenge")
	}
	c2, _ := New(Options{ID: "peer-1", Key: c.env.PeerKeys["peer-1"], Bundle: c.env.Get, StateDir: t.TempDir(), Lab: false})
	defer c2.Close()
	if err := c2.Lab("offline"); err == nil {
		t.Fatal("lab flag accepted with lab mode off")
	}
}
