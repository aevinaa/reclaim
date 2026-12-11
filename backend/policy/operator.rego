# Human RBAC (ARCHITECTURE_V2 §6.1). Evaluated by the gateway (pre-check), the
# coordinator and payment-api, always over roles taken from the EA directory (R6).
package reclaim.operator

import rego.v1

role_permissions := {
	"SystemAdministrator": {"incident:view", "peer:view", "peer:manage", "audit:read", "audit:verify", "policy:manage", "simulation:run"},
	"SecurityAnalyst": {"incident:view", "incident:declare", "issuer:declare-compromise", "recovery:revoke", "peer:view", "audit:read", "audit:verify", "simulation:run", "payment:test"},
	"RecoveryOperator": {"incident:view", "incident:declare", "recovery:initiate", "recovery:revoke", "peer:view", "audit:read", "payment:test"},
	"RecoveryApprover": {"incident:view", "recovery:approve", "recovery:revoke", "peer:view", "audit:read"},
	"Auditor": {"incident:view", "peer:view", "audit:read", "audit:verify"},
}

permissions contains p if {
	some r in input.operator.roles
	some p in role_permissions[r]
}

default allow := false

allow if {
	input.operator.status == "ACTIVE"
	every p in input.required {
		p in permissions
	}
	count(input.required) > 0
	not self_approval
	not lab_blocked
}

# R1: nobody approves or rejects their own declaration.
self_approval if {
	"recovery:approve" in input.required
	input.initiator == input.operator.id
}

lab_blocked if {
	"simulation:run" in input.required
	not input.lab_mode
}
