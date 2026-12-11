package coordinator

import (
	"testing"
	"time"
)

// J6: unverifiable evidence from a peer that answered is SUSPECT, not OFFLINE.
func TestPeerStateSuspectNotOffline(t *testing.T) {
	cases := []struct {
		name        string
		membership  string
		quarantined bool
		reachable   bool
		live        *peerLive
		want        string
	}{
		{"verified", "ACTIVE", false, true, &peerLive{LastOK: time.Now()}, "LIVE"},
		{"answered, bad signature", "ACTIVE", false, false, &peerLive{LastErr: "signature", Unverified: true}, "SUSPECT"},
		{"no answer", "ACTIVE", false, false, &peerLive{LastErr: "timeout"}, "OFFLINE"},
		{"never seen", "ACTIVE", false, false, nil, "OFFLINE"},
		{"quarantined", "ACTIVE", true, true, &peerLive{}, "QUARANTINED"},
		{"membership revoked", "REVOKED", false, true, &peerLive{}, "REVOKED"},
	}
	for _, c := range cases {
		if got := peerState(c.membership, c.quarantined, c.reachable, c.live); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
}
