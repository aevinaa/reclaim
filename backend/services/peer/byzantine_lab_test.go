//go:build lab

package peer

import (
	"context"
	"testing"
	"time"

	"github.com/phoenixmesh/phoenixmesh/internal/proto"
)

func TestByzantineEquivocationDetected(t *testing.T) {
	c := newCluster(t)
	ctx := context.Background()
	prop, _ := c.env.Proposal(t, time.Now().UTC().Truncate(time.Second), "EPOCH-E")
	for _, p := range c.peers {
		if _, err := p.Propose(ctx, prop); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.peers["peer-2"].Lab("byzantine"); err != nil {
		t.Fatal(err)
	}
	alt := prop
	alt.Authorization.Variant = "lab-conflicting-authorization"
	if _, err := c.peers["peer-2"].Propose(ctx, alt); err != nil {
		t.Fatalf("byzantine peer did not double-sign: %v", err)
	}
	for _, id := range []string{"peer-1", "peer-3", "peer-4", "peer-5"} {
		p := c.peers[id]
		eventually(t, id+" quarantines peer-2 and revokes both authorizations", func() bool {
			p.mu.Lock()
			defer p.mu.Unlock()
			_, q := p.st.Quarantined["peer-2"]
			return q && p.revokedLocked(prop.Authorization.Hash()) && p.revokedLocked(alt.Authorization.Hash())
		})
	}
	st, err := c.peers["peer-4"].Status(proto.StatusRequest{EpochID: "EPOCH-E", AuthorizationHash: prop.Authorization.Hash(), Nonce: nonce() + nonce()})
	if err != nil || st.Statement.State != proto.StateRevoked || len(st.Statement.Equivocations) == 0 {
		t.Fatalf("status after equivocation: %+v %v", st.Statement.State, err)
	}
}
