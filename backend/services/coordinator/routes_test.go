package coordinator

import (
	"path/filepath"
	"testing"

	"github.com/phoenixmesh/phoenixmesh/internal/testenv"
)

// C3: the coordinator's routes accept exactly the identities of ARCHITECTURE_V2 §16.2.
func TestRouteMatrix(t *testing.T) {
	env := testenv.New(t)
	c, err := New(Options{Bundle: env.Get, Allow: func(string, any) bool { return true }, AuditKey: env.Audit, StateDir: filepath.Join(t.TempDir(), "c"), Peers: &client{}, Lab: false})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	gw := []string{"gateway"}
	testenv.RouteMatrix(t, c.Router(), map[string][]string{
		"GET /healthz": {"*"}, "GET /metrics": {"monitor"},
		"GET /v2/audit": gw, "GET /v2/audit/checkpoints": gw, "GET /v2/audit/export": gw, "POST /v2/audit/verify": gw,
		"GET /v2/capsule": gw, "GET /v2/epochs/{id}": gw, "GET /v2/events": gw, "GET /v2/incidents": gw, "GET /v2/incidents/{id}": gw,
		"GET /v2/issuers": gw, "GET /v2/peers": gw, "GET /v2/revocations": gw, "GET /v2/revocations/{hash}": gw, "GET /v2/state": gw,
		"POST /v2/sign-requests": gw, "POST /v2/incidents": gw, "POST /v2/incidents/{id}/approve": gw, "POST /v2/incidents/{id}/reject": gw,
		"POST /v2/epochs/{id}/revoke": gw, "POST /v2/issuers/{kid}/compromise": gw, "POST /v2/lab/{scenario}": gw,
		"GET /v2/epochs/{id}/bundle": {"ledger-service"},
		"POST /v2/credentials":       {"payment-api"},
		"GET /v2/audit/segment":      {"peer-*"}, "POST /v2/peer/heartbeat": {"peer-*"}, "POST /v2/peer/vote": {"peer-*"},
	})
}
