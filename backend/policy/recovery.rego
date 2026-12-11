# Recovery authorization policy (ARCHITECTURE_V2 §7, §8). Evaluated by every peer
# before signing a vote, and by the coordinator before publishing a proposal.
# Signatures, hashes and the EA directory are verified in Go first; this policy
# decides on the verified facts.
package reclaim.recovery

import rego.v1

default allow := false

allow if count(deny) == 0

deny contains "declaration does not request recovery" if not input.declaration.requests_recovery

deny contains "self-approval (R1)" if input.approval.approver == input.declaration.initiator

deny contains "initiator lacks recovery:initiate" if not "recovery:initiate" in input.initiator_permissions

deny contains "approver lacks recovery:approve" if not "recovery:approve" in input.approver_permissions

deny contains "approver also holds initiate/declare (R2)" if {
	"recovery:approve" in input.approver_permissions
	some p in {"recovery:initiate", "incident:declare"}
	p in input.approver_permissions
}

deny contains "epoch lifetime exceeds maximum" if input.lifetime_seconds > input.limits.max_epoch_lifetime_seconds

deny contains "epoch lifetime must be positive" if input.lifetime_seconds <= 0

deny contains "credential TTL exceeds maximum" if input.authorization.max_credential_ttl_seconds > input.limits.max_credential_ttl_seconds

deny contains "permission outside capsule" if {
	some p in input.authorization.permissions
	not p in input.capsule.allowed_actions
}

deny contains "workload outside capsule" if {
	some w in input.authorization.workloads
	w != input.capsule.workload
}

deny contains "capsule not witnessed by this peer" if not input.capsule_witnessed

deny contains "conflicting live authorization" if input.conflicting_live_authorization

deny contains "authorization expired" if input.now_unix >= input.expires_unix
