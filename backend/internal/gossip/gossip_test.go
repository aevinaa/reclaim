package gossip_test

import (
	"testing"
	"time"

	"github.com/phoenixmesh/phoenixmesh/internal/gossip"
	"github.com/phoenixmesh/phoenixmesh/internal/sig"
	"github.com/phoenixmesh/phoenixmesh/internal/testenv"
)

func TestEnvelopeChecks(t *testing.T) {
	e := testenv.New(t)
	now := time.Now()
	env, _, err := gossip.New(e.PeerKeys["peer-1"], "peer-1", gossip.VoteCast, now.UnixNano(), 1, map[string]int{"x": 1}, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := gossip.Verify(e.Bundle, env, now); err != nil {
		t.Fatal(err)
	}
	forged := env
	forged.Sender = "peer-2"
	if gossip.Verify(e.Bundle, forged, now) == nil {
		t.Fatal("sender spoofing accepted")
	}
	if gossip.Verify(e.Bundle, env, now.Add(31*time.Second)) == nil {
		t.Fatal("stale message accepted")
	}
	_, rogue, _ := sig.NewKey()
	r, _, _ := gossip.New(rogue, "peer-6", gossip.Heartbeat, 1, 1, nil, now)
	if gossip.Verify(e.Bundle, r, now) == nil {
		t.Fatal("unknown sender accepted")
	}
	big := make([]byte, gossip.MaxMessage)
	if _, _, err := gossip.New(e.PeerKeys["peer-1"], "peer-1", gossip.Heartbeat, 2, 1, map[string][]byte{"b": big}, now); err == nil {
		t.Fatal("oversize message built")
	}
}

func TestReplayAndReorder(t *testing.T) {
	e := testenv.New(t)
	now := time.Now()
	r := gossip.NewReplay(nil)
	a, _, _ := gossip.New(e.PeerKeys["peer-1"], "peer-1", gossip.EpochRevocation, now.UnixNano(), 1, 1, now)
	b, _, _ := gossip.New(e.PeerKeys["peer-1"], "peer-1", gossip.RevocationAck, now.UnixNano()+1000, 1, 2, now)
	if !r.Accept(b, now) || !r.Accept(a, now) {
		t.Fatal("reordered messages from one sender must both be accepted")
	}
	if r.Accept(a, now) || r.Accept(b, now) {
		t.Fatal("replay accepted")
	}
	old, _, _ := gossip.New(e.PeerKeys["peer-1"], "peer-1", gossip.Heartbeat, now.Add(-2*gossip.ReorderWindow).UnixNano(), 1, 3, now)
	if r.Accept(old, now) {
		t.Fatal("message far below the high-water mark accepted")
	}
	// High-water marks persist across restarts.
	r2 := gossip.NewReplay(r.Marks())
	if r2.Accept(old, now) {
		t.Fatal("old message accepted after restart")
	}
}
