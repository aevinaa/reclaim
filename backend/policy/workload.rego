# Workload RBAC (ARCHITECTURE_V2 §6.3, §9.4). Evaluated by the coordinator when
# issuing recovery credentials and by the ledger on every request.
# Effective permissions = role ∩ token ∩ capsule ∩ epoch scope; anything more is denied.
package reclaim.workload

import rego.v1

default allow := false

# Credential issuance (coordinator).
allow if {
	input.mode == "issue"
	count(input.requested) > 0
	every p in input.requested {
		p in input.role_permissions
		p in input.capsule_actions
		p in input.epoch_permissions
	}
	input.evidence_matches_capsule
}

# Normal-IAM token at the ledger.
allow if {
	input.mode == "request"
	input.credential == "normal"
	input.action in input.role_permissions
	input.action in input.token_permissions
	every p in input.token_permissions {
		p in input.role_permissions
	}
}

# Recovery token at the ledger.
allow if {
	input.mode == "request"
	input.credential == "recovery"
	input.action in input.role_permissions
	input.action in input.token_permissions
	input.action in input.capsule_actions
	input.action in input.epoch_permissions
	input.resource in input.epoch_resources
	every p in input.token_permissions {
		p in input.role_permissions
		p in input.capsule_actions
		p in input.epoch_permissions
	}
}
