package main

import (
	"fmt"
	"strings"
)

// Local-profile port plan (ARCHITECTURE_V2 §14, §15). Every link between the
// coordinator (node 0), peers (nodes 1–5) and the ledger (node 6) goes through
// `reclaim relay`, one listener per directed pair, so that cutting a pair is a
// real TCP failure for both services.
const (
	PortGateway     = 8443
	PortCoordinator = 9100
	PortPeerHTTP    = 9200 // + n
	PortPeerP2P     = 9300 // + n
	PortLedger      = 9400
	PortPayment     = 9500
	PortNormalIAM   = 9600
	PortRelayCtl    = 20999
	relayHTTPBase   = 21000 // + src*10 + dst
	relayP2PBase    = 22000 // + src*10 + dst
)

func nodeIndex(id string) int {
	switch id {
	case "coordinator":
		return 0
	case "ledger-service":
		return 6
	}
	var n int
	if _, err := fmt.Sscanf(id, "peer-%d", &n); err == nil {
		return n
	}
	return -1
}

func nodeName(i int) string {
	switch i {
	case 0:
		return "coordinator"
	case 6:
		return "ledger-service"
	}
	return fmt.Sprintf("peer-%d", i)
}

// Route is one relay listener.
type Route struct {
	Listen int    `json:"listen"`
	Target int    `json:"target"`
	Src    string `json:"src"`
	Dst    string `json:"dst"`
	Kind   string `json:"kind"` // http | p2p
}

func targetHTTP(dst int) int {
	switch dst {
	case 0:
		return PortCoordinator
	case 6:
		return PortLedger
	}
	return PortPeerHTTP + dst
}

// Routes lists every relayed directed link.
func Routes() []Route {
	var out []Route
	add := func(s, d int) {
		out = append(out, Route{Listen: relayHTTPBase + s*10 + d, Target: targetHTTP(d), Src: nodeName(s), Dst: nodeName(d), Kind: "http"})
	}
	for p := 1; p <= 5; p++ {
		add(0, p) // coordinator -> peer
		add(p, 0) // peer -> coordinator
		add(6, p) // ledger -> peer
		add(p, 6) // peer -> ledger
		for q := 1; q <= 5; q++ {
			if p != q {
				out = append(out, Route{Listen: relayP2PBase + p*10 + q, Target: PortPeerP2P + q, Src: nodeName(p), Dst: nodeName(q), Kind: "p2p"})
			}
		}
	}
	return out
}

func url(port int) string { return fmt.Sprintf("https://127.0.0.1:%d", port) }

// AddrsFor returns RECLAIM_ADDRS for a service in the local profile.
func AddrsFor(id string) string {
	var kv []string
	add := func(k string, port int) { kv = append(kv, k+"="+url(port)) }
	src := nodeIndex(id)
	viaRelay := func(dst int) int {
		if src >= 0 {
			return relayHTTPBase + src*10 + dst
		}
		return targetHTTP(dst)
	}
	switch {
	case id == "coordinator":
		for p := 1; p <= 5; p++ {
			add(nodeName(p), viaRelay(p))
		}
		add("ledger-service", PortLedger)
		add("payment-api", PortPayment)
		add("normal-iam", PortNormalIAM)
	case id == "ledger-service":
		for p := 1; p <= 5; p++ {
			add(nodeName(p), viaRelay(p))
		}
		add("coordinator", PortCoordinator)
	case strings.HasPrefix(id, "peer-"):
		add("coordinator", viaRelay(0))
		add("ledger-service", viaRelay(6))
	case id == "gateway":
		add("coordinator", PortCoordinator)
		add("payment-api", PortPayment)
	case id == "payment-api":
		add("coordinator", PortCoordinator)
		add("ledger-service", PortLedger)
		add("normal-iam", PortNormalIAM)
	}
	return strings.Join(kv, ",")
}

// MeshBootstrap returns MESH_BOOTSTRAP for peer p (local profile).
func MeshBootstrap(p int) string {
	var kv []string
	for q := 1; q <= 5; q++ {
		if q != p {
			kv = append(kv, fmt.Sprintf("peer-%d=/ip4/127.0.0.1/tcp/%d", q, relayP2PBase+p*10+q))
		}
	}
	return strings.Join(kv, ",")
}

// PartitionCuts returns the routes to cut to separate `minority` from everything else.
func PartitionCuts(minority map[string]bool) []int {
	var out []int
	for _, r := range Routes() {
		if minority[r.Src] != minority[r.Dst] {
			out = append(out, r.Listen)
		}
	}
	return out
}
