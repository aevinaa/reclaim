package ledger

import (
	"testing"

	"github.com/phoenixmesh/phoenixmesh/internal/testenv"
)

// C3: the ledger's routes accept exactly the identities of ARCHITECTURE_V2 §16.4.
func TestRouteMatrix(t *testing.T) {
	testenv.RouteMatrix(t, newRig(t).l.Router(), map[string][]string{
		"GET /healthz":                      {"*"},
		"GET /metrics":                      {"monitor"},
		"GET /v2/transactions":              {"payment-api", "reporting-api"},
		"GET /v2/transactions/by-key/{key}": {"payment-api", "reporting-api"},
		"POST /v2/transactions":             {"payment-api", "reporting-api"},
		"POST /v2/revocations":              {"coordinator", "peer-*"},
		"POST /v2/trust/issuer-compromise":  {"coordinator", "peer-*"},
	})
}
