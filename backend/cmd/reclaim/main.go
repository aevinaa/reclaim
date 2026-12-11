// Command reclaim is the RECLAIM tooling: init, ea, sign, fault, relay, local,
// audit, healthcheck. `reclaim sign` makes no network connections.
package main

import (
	"fmt"
	"os"
)

var Version = "v2.0.0-dev"

const usage = `reclaim — RECLAIM v2 tooling

  reclaim init        [--dir deploy] [--policy backend/policy]
  reclaim ea ...      Enrollment Authority (offline): enroll-operator, remove-operator, rotate-peer,
                      revoke-peer, enroll-peer, trust-iam-key, capsule create|revoke, pin-policy,
                      set-release-key, show
  reclaim sign ...    operator signing utility (no network): init, sign, pubkey, rotate, version
  reclaim local ...   no-Docker profile: up [--lab], down, status
  reclaim relay       TCP relay for local partitions (started by 'reclaim local up')
  reclaim fault ...   real faults: kill|start|restart <svc>, partition <peers>, heal,
                      steal-iam-key, byzantine <peer> (lab build); add --docker for Compose
  reclaim audit verify <export.json> [--dir deploy] [--peers id=url,...] [--offline]
  reclaim healthcheck [--console] <https-url>   (inside a service container)
  reclaim version
`

func main() {
	if len(os.Args) < 2 {
		fmt.Print(usage)
		os.Exit(2)
	}
	var err error
	args := os.Args[2:]
	switch os.Args[1] {
	case "init":
		err = cmdInit(args)
	case "ea":
		err = cmdEA(args)
	case "sign":
		err = cmdSign(args)
	case "local":
		err = cmdLocal(args)
	case "relay":
		err = cmdRelay(args)
	case "fault":
		err = cmdFault(args)
	case "audit":
		err = cmdAudit(args)
	case "healthcheck":
		err = cmdHealthcheck(args)
	case "version":
		fmt.Println("reclaim", Version)
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		fmt.Print(usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}
