package peer

import (
	"testing"

	"github.com/phoenixmesh/phoenixmesh/internal/testenv"
)

// C3, H8: the peer's routes accept exactly the identities of ARCHITECTURE_V2 §16.3.
func TestRouteMatrix(t *testing.T) {
	c := newCluster(t)
	testenv.RouteMatrix(t, c.peers["peer-1"].Router(), map[string][]string{
		"GET /healthz":                     {"*"},
		"GET /metrics":                     {"monitor"},
		"GET /v2/checkpoints":              {"coordinator", "audit-verifier", "ledger-service"},
		"GET /v2/revocations/digest":       {"ledger-service"},
		"POST /v2/challenge":               {"coordinator"},
		"POST /v2/checkpoint":              {"coordinator"},
		"POST /v2/lab/{flag}":              {"coordinator"},
		"POST /v2/proposal":                {"coordinator"},
		"POST /v2/revocations":             {"coordinator"},
		"POST /v2/revocations/items":       {"ledger-service"},
		"POST /v2/status":                  {"ledger-service"},
		"POST /v2/trust/issuer-compromise": {"coordinator"},
		"POST /v2/witness":                 {"coordinator"},
	})
}
