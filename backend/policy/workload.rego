package phoenix.workload
import rego.v1
default allow := false
allowed := {"ledger:read", "ledger:write"}
allow if { input.workload_id == "payment-api"; input.image_digest == input.capsule.image_digest; input.config_hash == input.capsule.config_hash; every permission in input.permissions { permission in allowed } }
