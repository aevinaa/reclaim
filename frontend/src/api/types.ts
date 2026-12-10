/*
 * Response types for the PhoenixMesh backend.
 *
 * Each type mirrors a Go struct or a JSON object built by a handler. The
 * source is named on every type so the two can be kept in step. Field names
 * are the backend's JSON names, unchanged.
 */

/** phoenix/domain/types.go — PeerStatus */
export type PeerStatus = 'VERIFIED' | 'SUSPECT' | 'QUARANTINED' | 'REVOKED' | 'OFFLINE'

/** phoenix/domain/types.go — EpochStatus */
export type EpochStatus =
  | 'PROPOSED'
  | 'VOTING'
  | 'AUTHORIZED'
  | 'ACTIVE'
  | 'DEGRADED'
  | 'REVOKING'
  | 'REVOKED'
  | 'EXPIRED'
  | 'FAILED'

/** phoenix/domain/types.go — Peer */
export interface Peer {
  id: string
  label: string
  public_key: string
  fingerprint: string
  roles: string[] | null
  status: PeerStatus
  recovery_participant: boolean
  /** RFC 3339; the Go zero time ("0001-01-01T00:00:00Z") when never seen. */
  last_heartbeat: string
}

/** phoenix/domain/types.go — MeshLink (gossip evidence between two peers) */
export interface MeshLink {
  source: string
  target: string
  transport: string
  verified: boolean
}

/** phoenix/domain/types.go — MeshNodeEvidence */
export interface MeshNodeEvidence {
  peer_id: string
  libp2p_peer_id: string
  listen_addresses: string[] | null
}

/** phoenix/domain/types.go — WitnessSignature */
export interface WitnessSignature {
  peer_id: string
  signature: string
  witnessed_at: string
}

/** phoenix/domain/types.go — TrustCapsule. status: PROPOSED | KNOWN_GOOD | WITNESS_QUORUM_LOST */
export interface TrustCapsule {
  capsule_id: string
  version: number
  created_at: string
  environment: string
  workload_id: string
  service_name: string
  container_image: string
  image_digest: string
  config_hash: string
  dependencies: string[] | null
  allowed_resources: string[] | null
  allowed_actions: string[] | null
  normal_identity: string
  recovery_identity: string
  policy_bundle_hash: string
  recovery_priority: number
  maximum_emergency_ttl_seconds: number
  previous_capsule_hash?: string
  witness_signatures?: WitnessSignature[] | null
  status: string
  hash: string
}

/** phoenix/domain/types.go — RecoveryEpoch */
export interface RecoveryEpoch {
  epoch_id: string
  incident_id: string
  created_at: string
  expires_at: string
  status: EpochStatus
  reason: string
  initiator: string
  threshold: number
  approved_peer_ids: string[] | null
  authorized_workloads: string[] | null
  authorized_resources: string[] | null
  maximum_credential_ttl_seconds: number
  capsule_version: number
  trust_snapshot_hash: string
  ephemeral_issuer_public_key: string
  authorization_signatures: Record<string, string> | null
  /** NONE | BURNED | SIGNER_QUARANTINED */
  revocation_state: string
}

/** phoenix/domain/types.go — EpochAuthorization (the document peers sign) */
export interface EpochAuthorization {
  epoch_id: string
  incident_id: string
  created_at: string
  expires_at: string
  threshold: number
  authorized_workloads: string[] | null
  authorized_resources: string[] | null
  maximum_credential_ttl_seconds: number
  trust_snapshot_hash: string
  ephemeral_issuer_public_key: string
}

/** phoenix/domain/types.go — AuditEvent */
export interface AuditEvent {
  sequence: number
  timestamp: string
  event_type: string
  actor: string
  incident_id?: string
  epoch_id?: string
  payload: Record<string, unknown> | null
  previous_hash: string
  current_hash: string
  signature: string
}

/** phoenix/coordinator/trust.go — TrustEvidence (result of a fresh identity challenge) */
export interface TrustEvidence {
  peer_id: string
  /** ELIGIBLE | UNREACHABLE | UNVERIFIED | EQUIVOCATION */
  verdict: string
  reason: string
  identity_verified: boolean
  checked_at: string
  latency_ms: number
  proof_hash: string
}

/** phoenix/coordinator/trust.go — Automation */
export interface Automation {
  enabled: boolean
  selected_signers: string[] | null
  switches: number
  last_switch: string
  reason: string
}

/** phoenix/coordinator/analyst.go — Assessment */
export interface Assessment {
  peer_id: string
  classification: string
  explanation: string
  recommendation: string
}

/** phoenix/coordinator/analyst.go — AnalystReport */
export interface AnalystReport {
  /** DISABLED | WAITING | ANALYZING | READY | STALE | ERROR ... */
  status: string
  model: string
  generated_at: string
  evidence_at: string
  assessments: Assessment[] | null
  error?: string
  latency_ms: number
  stale: boolean
}

/** GET /api/state — phoenix/coordinator/server.go getState + publicStateLocked */
export interface CoordinatorState {
  product: string
  /** HEALTHY | COMPROMISED */
  primary_iam: string
  /** ONLINE | DEGRADED */
  application_status: string
  /** DORMANT | ACTIVE */
  recovery_mesh: string
  /** SECURE | SAFE_MODE */
  security_level: string
  current_step: number
  quorum: { votes: number; threshold: number }
  peers: Peer[]
  capsules: TrustCapsule[]
  epoch: RecoveryEpoch | null
  /** The last 30 audit events. Use GET /api/audit for the full chain. */
  events: AuditEvent[]
  metrics: {
    phoenix_peers_total: number
    phoenix_peers_verified: number
    phoenix_quorum_votes: number
    phoenix_epoch_active: boolean
  }
  mesh_links: MeshLink[]
  mesh_nodes: MeshNodeEvidence[]
  trust_evidence: Record<string, TrustEvidence>
  automation: Automation
  analyst: AnalystReport
  runtime_mode: string
}

/** GET /api/audit */
export interface AuditLog {
  events: AuditEvent[]
  public_key: string
}

/** POST /api/audit/verify — 200 when valid, 409 when the chain fails verification */
export interface AuditVerification {
  valid: boolean
  message: string
  events?: number
}

/** GET /api/epoch/authorization (200). The backend answers 404 when there is no epoch. */
export interface EpochAuthorizationResponse {
  epoch_id: string
  status: EpochStatus
  public_key: string
  expires_at: string
  threshold: number
  signatures: Record<string, string> | null
  revocation_state: string
  authorization_hash: string
  authorization: EpochAuthorization
}

/** POST /api/actions/{action} — success body */
export interface ActionResult {
  ok: boolean
  action: string
}

/** POST /api/autonomy/toggle */
export interface AutonomyResult {
  enabled: boolean
  message: string
}

/** POST /api/lab/equivocate/{peerID} */
export interface LabResult {
  message: string
}

/** POST /api/recovery/vote/{peerID} */
export interface VoteResult {
  accepted: boolean
}

/** POST {payment}/api/pay — apps/payment/server.go. `ledger` is the ledger's own JSON reply. */
export interface PaymentResult {
  identity_source: 'NORMAL_IAM' | 'RECOVERY_EPOCH' | string
  ledger: {
    accepted?: boolean
    authenticated_subject?: string
    issuer?: string
    transaction_id?: number
    error?: string
    ok?: boolean
  }
}

/** The adversarial actions accepted by POST /api/actions/{action}. */
export type CoordinatorAction =
  | 'compromise-iam'
  | 'tamper-workload'
  | 'excess-privilege'
  | 'rogue-peer'
  | 'replay-old-vote'
  | 'kill-peer'
  | 'restore-peer'
  | 'burn-epoch'
  | 'reset'

/** GET /metrics — Prometheus text, parsed into name → value. */
export type Metrics = Record<string, number>
