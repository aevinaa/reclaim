package audit_test

import (
	"crypto/ed25519"
	"testing"
	"time"

	"github.com/phoenixmesh/phoenixmesh/internal/audit"
	"github.com/phoenixmesh/phoenixmesh/internal/proto"
	"github.com/phoenixmesh/phoenixmesh/internal/sig"
	"github.com/phoenixmesh/phoenixmesh/internal/testenv"
)

func chain(t *testing.T, key ed25519.PrivateKey, n int) []audit.Event {
	return chainP(t, key, n, "real")
}

func chainP(t *testing.T, key ed25519.PrivateKey, n int, tag string) []audit.Event {
	var ev []audit.Event
	for i := 0; i < n; i++ {
		var prev *audit.Event
		if len(ev) > 0 {
			prev = &ev[len(ev)-1]
		}
		e, err := audit.Build(key, prev, "TEST", "t", false, map[string]any{"i": i, "tag": tag}, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		ev = append(ev, e)
	}
	return ev
}

func anchor(t *testing.T, env *testenv.Env, ev []audit.Event, seq int, peers ...string) audit.AnchoredCheckpoint {
	cp := proto.Checkpoint{Seq: int64(seq), HeadHash: ev[seq-1].Hash, At: proto.FormatTime(time.Now())}
	a := audit.AnchoredCheckpoint{Checkpoint: cp}
	for _, p := range peers {
		c := proto.CheckpointSig{CheckpointHash: cp.Hash(), Seq: cp.Seq, HeadHash: cp.HeadHash, PeerID: p}
		s, _ := sig.Sign(env.PeerKeys[p], sig.PeerCheckpoint, c)
		a.Sigs = append(a.Sigs, proto.SignedCheckpointSig{Sig: c, Signature: s})
	}
	return a
}

func TestAuditStates(t *testing.T) {
	env := testenv.New(t)
	pub := env.Audit.Public().(ed25519.PublicKey)
	ev := chain(t, env.Audit, 30)
	full := anchor(t, env, ev, 30, "peer-1", "peer-2", "peer-3")
	if r := audit.Verify(ev, pub, env.Bundle, []audit.AnchoredCheckpoint{full}); r.Status != audit.Valid {
		t.Fatalf("anchored chain: %+v", r)
	}
	if r := audit.Verify(ev, pub, env.Bundle, nil); r.Status != audit.Unverified {
		t.Fatalf("no anchors must be UNVERIFIED: %+v", r)
	}
	two := anchor(t, env, ev, 30, "peer-1", "peer-2")
	if r := audit.Verify(ev, pub, env.Bundle, []audit.AnchoredCheckpoint{two}); r.Status != audit.Unverified {
		t.Fatalf("2 countersignatures must not anchor: %+v", r)
	}
	if r := audit.Verify(ev[:25], pub, env.Bundle, []audit.AnchoredCheckpoint{full}); r.Status != audit.Invalid {
		t.Fatalf("truncation must be INVALID: %+v", r)
	}
	// Rewrite: a forged chain signed with the real audit key but different content.
	forged := chainP(t, env.Audit, 30, "forged")
	if r := audit.Verify(forged, pub, env.Bundle, []audit.AnchoredCheckpoint{full}); r.Status != audit.Invalid {
		t.Fatalf("rewrite must be INVALID: %+v", r)
	}
	_, other, _ := sig.NewKey()
	if r := audit.Verify(chain(t, other, 3), pub, env.Bundle, nil); r.Status != audit.Invalid {
		t.Fatalf("wrong key must be INVALID: %+v", r)
	}
	mid := anchor(t, env, ev, 25, "peer-1", "peer-2", "peer-4")
	if r := audit.Verify(ev, pub, env.Bundle, []audit.AnchoredCheckpoint{mid}); r.Status != audit.Unverified || r.UnanchoredTail != 5 {
		t.Fatalf("events after the anchor must be UNVERIFIED: %+v", r)
	}
	tamper := append([]audit.Event(nil), ev...)
	tamper[10].Actor = "someone-else"
	if r := audit.Verify(tamper, pub, env.Bundle, []audit.AnchoredCheckpoint{full}); r.Status != audit.Invalid {
		t.Fatalf("edited event must be INVALID: %+v", r)
	}
}

func TestSegment(t *testing.T) {
	env := testenv.New(t)
	ev := chain(t, env.Audit, 10)
	head, seq, err := audit.VerifySegment(ev[4].Hash, 5, ev[5:], env.Audit.Public().(ed25519.PublicKey))
	if err != nil || seq != 10 || head != ev[9].Hash {
		t.Fatalf("segment: %v", err)
	}
	if _, _, err := audit.VerifySegment(ev[3].Hash, 4, ev[5:], env.Audit.Public().(ed25519.PublicKey)); err == nil {
		t.Fatal("non-extending segment accepted")
	}
}
