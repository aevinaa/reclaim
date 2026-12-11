# Peer eligibility to count toward the 3-of-5 quorum (ARCHITECTURE_V2 §6.2).
# Evaluated by the coordinator and the ledger for every vote they count.
package reclaim.peer

import rego.v1

default allow := false

allow if {
	input.peer.status == "ACTIVE"
	"SIGNER" in input.peer.capabilities
	not input.quarantined
	input.signature_valid
	input.bound_to_authorization
}
