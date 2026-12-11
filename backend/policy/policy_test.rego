# Run with: opa test backend/policy -v   (also exercised from Go: internal/policy/policy_test.go)
package reclaim.policy_test

import rego.v1

import data.reclaim.operator
import data.reclaim.peer
import data.reclaim.recovery
import data.reclaim.workload

op(roles) := {"id": "u1", "roles": roles, "status": "ACTIVE"}

test_auditor_cannot_approve if not operator.allow with input as {"operator": op(["Auditor"]), "required": ["recovery:approve"]}

test_auditor_cannot_declare if not operator.allow with input as {"operator": op(["Auditor"]), "required": ["incident:declare"]}

test_auditor_can_read if operator.allow with input as {"operator": op(["Auditor"]), "required": ["audit:read"]}

test_admin_cannot_approve if not operator.allow with input as {"operator": op(["SystemAdministrator"]), "required": ["recovery:approve"]}

test_admin_cannot_initiate if not operator.allow with input as {"operator": op(["SystemAdministrator"]), "required": ["recovery:initiate"]}

test_operator_cannot_self_approve if not operator.allow with input as {"operator": op(["RecoveryApprover"]), "required": ["recovery:approve"], "initiator": "u1"}

test_approver_can_approve_other if operator.allow with input as {"operator": op(["RecoveryApprover"]), "required": ["recovery:approve"], "initiator": "u2"}

test_revoked_operator_denied if not operator.allow with input as {"operator": {"id": "u1", "roles": ["RecoveryOperator"], "status": "REVOKED"}, "required": ["incident:view"]}

test_empty_requirement_denied if not operator.allow with input as {"operator": op(["SystemAdministrator"]), "required": []}

test_lab_requires_lab_mode if not operator.allow with input as {"operator": op(["SecurityAnalyst"]), "required": ["simulation:run"], "lab_mode": false}

test_lab_allowed_in_lab_mode if operator.allow with input as {"operator": op(["SecurityAnalyst"]), "required": ["simulation:run"], "lab_mode": true}

good_recovery := {
	"declaration": {"requests_recovery": true, "initiator": "alice"},
	"approval": {"approver": "bob"},
	"initiator_permissions": ["incident:declare", "recovery:initiate"],
	"approver_permissions": ["recovery:approve"],
	"lifetime_seconds": 600,
	"limits": {"max_epoch_lifetime_seconds": 600, "max_credential_ttl_seconds": 120},
	"authorization": {"max_credential_ttl_seconds": 120, "permissions": ["ledger:write"], "workloads": ["payment-api"]},
	"capsule": {"allowed_actions": ["ledger:read", "ledger:write"], "workload": "payment-api"},
	"capsule_witnessed": true,
	"conflicting_live_authorization": false,
	"now_unix": 100,
	"expires_unix": 700,
}

test_recovery_allows_valid if recovery.allow with input as good_recovery

test_recovery_denies_self_approval if not recovery.allow with input as object.union(good_recovery, {"approval": {"approver": "alice"}})

test_recovery_denies_long_epoch if not recovery.allow with input as object.union(good_recovery, {"lifetime_seconds": 601})

test_recovery_denies_conflict if not recovery.allow with input as object.union(good_recovery, {"conflicting_live_authorization": true})

test_recovery_denies_scope_outside_capsule if not recovery.allow with input as object.union(good_recovery, {"authorization": {"max_credential_ttl_seconds": 120, "permissions": ["iam:admin"], "workloads": ["payment-api"]}})

test_recovery_denies_unwitnessed if not recovery.allow with input as object.union(good_recovery, {"capsule_witnessed": false})

test_peer_eligible if peer.allow with input as {"peer": {"status": "ACTIVE", "capabilities": ["SIGNER"]}, "quarantined": false, "signature_valid": true, "bound_to_authorization": true}

test_peer_quarantined if not peer.allow with input as {"peer": {"status": "ACTIVE", "capabilities": ["SIGNER"]}, "quarantined": true, "signature_valid": true, "bound_to_authorization": true}

test_peer_observer if not peer.allow with input as {"peer": {"status": "ACTIVE", "capabilities": ["OBSERVER"]}, "quarantined": false, "signature_valid": true, "bound_to_authorization": true}

test_readonly_cannot_write if not workload.allow with input as {"mode": "request", "credential": "normal", "action": "ledger:write", "role_permissions": ["ledger:read"], "token_permissions": ["ledger:read"]}

test_payment_can_write if workload.allow with input as {"mode": "request", "credential": "normal", "action": "ledger:write", "role_permissions": ["ledger:read", "ledger:write"], "token_permissions": ["ledger:write"]}

test_token_claiming_more_rejected if not workload.allow with input as {"mode": "request", "credential": "normal", "action": "ledger:write", "role_permissions": ["ledger:read", "ledger:write"], "token_permissions": ["ledger:write", "iam:admin"]}

test_issue_excess_denied if not workload.allow with input as {"mode": "issue", "requested": ["iam:admin"], "role_permissions": ["ledger:write"], "capsule_actions": ["ledger:write"], "epoch_permissions": ["ledger:write"], "evidence_matches_capsule": true}

test_issue_tampered_denied if not workload.allow with input as {"mode": "issue", "requested": ["ledger:write"], "role_permissions": ["ledger:write"], "capsule_actions": ["ledger:write"], "epoch_permissions": ["ledger:write"], "evidence_matches_capsule": false}
