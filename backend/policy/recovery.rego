package phoenix.recovery
import rego.v1
default allow := false
allow if { input.verified_peers >= input.threshold; input.threshold == 3; input.status == "VOTING" }
