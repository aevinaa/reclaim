package phoenix.peer
import rego.v1
default may_vote := false
may_vote if { input.membership.registered; input.membership.recovery_participant; input.status == "VERIFIED"; not input.quarantined; input.signature_valid; input.fresh }
