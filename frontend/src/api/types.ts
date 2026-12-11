/* Shapes of the v2 gateway API (ARCHITECTURE_V2 §16.1, §22.2). */

export interface Session {
  operator_id: string
  display_name: string
  roles: string[]
  permissions: string[]
  csrf_token: string
  lab_mode: boolean
  idle_expires_at: string
  absolute_expires_at: string
}

export interface AuditEvent {
  seq: number
  time: string
  type: string
  actor: string
  simulated: boolean
  payload: Record<string, unknown> | null
  prev_hash: string
  hash: string
  signature: string
}

export interface Transition {
  from: string
  to: string
  at: string
  reason: string
}

export interface OperatorSignature {
  domain: string
  payload_hash: string
  operator_id: string
  key_fingerprint: string
  signature: string
}

export interface Scope {
  workloads: string[]
  resources: string[]
  permissions: string[]
}

export interface Declaration {
  incident_id: string
  incident_type: string
  summary: string
  initiator: string
  evidence_hashes: string[]
  requests_recovery: boolean
  capsule_hash?: string
  scope?: Scope
  max_credential_ttl_seconds?: number
  epoch_lifetime_seconds?: number
  created_at: string
  expires_at: string
}

export interface Receipt {
  revocation_hash: string
  epoch_id: string
  kind: string
  received_at: string
  trust_seq: number
  fence_txn_seq: number
}

export interface RevStatus {
  hash: string
  kind: 'epoch-revocation' | 'issuer-compromise'
  epoch_id?: string
  kid?: string
  status: string[]
  acked_by: string[] | null
  receipt?: Receipt
  created_at: string
  explanation: string
}

export interface SignedVote {
  vote: { authorization_hash: string; epoch_id: string; peer_id: string; signed_at: string }
  signature: string
}

export interface Authorization {
  epoch_id: string
  incident_id: string
  trust_snapshot_hash: string
  workloads: string[]
  resources: string[]
  permissions: string[]
  max_credential_ttl_seconds: number
  created_at: string
  expires_at: string
  membership_version: number
}

export interface IncidentView {
  id: string
  declaration: { payload: Declaration; operator_signature: OperatorSignature }
  approval?: { payload: { approver: string; created_at: string; expires_at: string }; operator_signature: OperatorSignature }
  rejection?: { payload: { approver: string; reason: string }; operator_signature: OperatorSignature }
  status: string
  epoch_id?: string
  authorization?: Authorization
  votes: Record<string, SignedVote>
  vote_errors: Record<string, string>
  history: Transition[]
  credentials_issued: number
  simulated: boolean
  created_at: string
  declaration_hash: string
  authorization_hash?: string
  signers: string[]
  revocations: RevStatus[]
  expires_at?: string
}

export interface AnalystReport {
  status: string
  advisory: boolean
  model?: string
  assessments: string[]
  error?: string
  generated_at?: string
}

export interface StateView {
  server_time: string
  lab_mode: boolean
  safe_mode: boolean
  quorum: { eligible: number; threshold: number; total: number }
  membership_version: number
  directory_version: number
  trust_version: number
  policy_bundle_hash: string
  active_epoch: IncidentView | null
  open_declarations: number
  issuers_distrust_declared: string[]
  audit: { events: number; anchored_seq: number }
  recent_events: AuditEvent[]
  analyst: AnalystReport | null
}

export interface PeerView {
  id: string
  /** LIVE | SUSPECT (answered, evidence did not verify) | OFFLINE | QUARANTINED | REVOKED */
  state: 'LIVE' | 'SUSPECT' | 'OFFLINE' | 'QUARANTINED' | 'REVOKED'
  membership_status: string
  capabilities: string[]
  libp2p_id: string
  key_fingerprint: string
  reachable: boolean
  last_challenge_ok?: string
  last_error?: string
  eligible: boolean
  quarantined: boolean
  quarantine_proof?: string
  verified_links: string[]
  mutual_links: string[]
  witnessed_current_capsule: boolean
  checkpoint_seq: number
  lab_simulated_offline: boolean
  lab_byzantine: boolean
  newer_manifest_seen?: number
}

export interface PeersView {
  server_time: string
  membership_version: number
  threshold: number
  eligible: number
  safe_mode: boolean
  peers: PeerView[]
}

export interface Capsule {
  version: number
  capsule_hash: string
  workload: string
  image_digest: string
  config_hash: string
  source_commit: string
  built_at: string
  valid_until: string
  allowed_actions: string[]
  revoked?: boolean
}

export interface CapsuleView {
  server_time: string
  policy_bundle_hash: string
  capsules: { capsule: Capsule; trusted: boolean; witnessed_by: string[] | null; invalid_reason: string; note: string }[] | null
}

export interface AuditPage {
  server_time: string
  total: number
  offset: number
  events: AuditEvent[]
}

export interface AuditResult {
  status: 'VALID' | 'INVALID' | 'UNVERIFIED'
  reasons: string[] | null
  events: number
  anchored_seq: number
  anchored_by: string[] | null
  unanchored_tail: number
}

export interface CheckpointsView {
  server_time: string
  checkpoints: { checkpoint: { seq: number; head_hash: string; at: string }; anchored_by: string[] | null }[] | null
}

export interface IssuersView {
  server_time: string
  issuers: { kid: string; not_before: string; retired: boolean; distrust: RevStatus | null }[] | null
}

export interface SigningRequest {
  domain: string
  payload: unknown
  payload_hash: string
  short_code: string
}

export interface Prepared {
  action: string
  request: SigningRequest
  block: string
  fields: Record<string, unknown>
  expires_at: string
}

export interface PaymentAttempt {
  credential: string
  ledger_status: number
  ledger_result?: { txn_seq: number; credential: string; epoch_id?: string; committed_at: string }
  error?: string
}

export interface PaymentResult {
  committed: boolean
  credential?: string
  attempts: PaymentAttempt[]
}

export interface LabResult {
  scenario: string
  simulated: boolean
  outcome: string
  detail?: unknown
}
