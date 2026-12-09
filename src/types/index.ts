// Shared domain types for the RECLAIM console.
// Components depend on these shapes only, so mock data can later be swapped
// for API responses without touching the UI.

export type Tone = 'ok' | 'warn' | 'crit' | 'info' | 'neutral'

export type PeerId = 'peer-1' | 'peer-2' | 'peer-3' | 'peer-4' | 'peer-5'

/** Network reachability of a peer as seen by the mesh. */
export type PeerConnection = 'ONLINE' | 'DEGRADED' | 'PARTITIONED' | 'OFFLINE' | 'ISOLATED'

/** Result of Ed25519 identity verification (challenge-response). */
export type PeerIdentity = 'VERIFIED' | 'SUSPECT' | 'QUARANTINED' | 'UNVERIFIED'

export type VoteStatus = 'APPROVED' | 'PENDING' | 'NO_RESPONSE' | 'NOT_ELIGIBLE'

export type ChallengeResult = 'PASS' | 'FAIL' | 'TIMEOUT'

export type WitnessState = 'VALID' | 'INVALIDATED' | 'NONE'

export interface Peer {
  id: PeerId
  short: string
  zone: string
  address: string
  nodeId: string
  publicKey: string
  connection: PeerConnection
  identity: PeerIdentity
  eligible: boolean
  eligibilityNote: string
  vote: VoteStatus
  voteAt?: string
  lastChallengeAt: string
  challengeResult: ChallengeResult
  latencyMs: number | null
  uptime: string
  witness: WitnessState
  /** Round-trip latency samples, oldest first, 5-minute spacing. null = no response. */
  latencyHistory: (number | null)[]
}

export type LinkState = 'up' | 'degraded' | 'down' | 'blocked'

export interface PeerLink {
  a: PeerId
  b: PeerId
  state: LinkState
  latencyMs: number | null
}

export type EventSeverity = 'INFO' | 'SUCCESS' | 'WARNING' | 'CRITICAL'

export type EventCategory = 'identity' | 'peer' | 'recovery' | 'security' | 'audit' | 'service'

export interface LogEntry {
  id: string
  at: string
  severity: EventSeverity
  type: string
  message: string
  actor?: string
}

export interface ActivityEvent extends LogEntry {
  category: EventCategory
  peerId?: PeerId
  incidentId?: string
}

export type IncidentSeverity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW'

export type IncidentStatus = 'OPEN' | 'INVESTIGATING' | 'CONTAINED' | 'RESOLVED'

export interface IncidentHistoryItem {
  at: string
  actor: string
  message: string
}

export interface Incident {
  id: string
  title: string
  category: string
  severity: IncidentSeverity
  status: IncidentStatus
  detectedAt: string
  updatedAt: string
  components: string[]
  source: string
  summary: string
  response: string
  epochId?: string
  peerId?: PeerId
  history: IncidentHistoryItem[]
}

export type EpochState = 'PENDING' | 'ACTIVE' | 'BURNED' | 'EXPIRED' | 'REVOKED'

export interface RecoveryEpoch {
  id: string
  incidentId: string
  state: EpochState
  declaredAt: string
  expiresAt: string
  maxLifetimeMinutes: number
  threshold: number
  totalPeers: number
  credentialTtlSeconds: number
  snapshotHash: string
  issuerKey: string
  workload: string
  scope: string[]
}

export type StageState = 'complete' | 'active' | 'pending' | 'failed'

export interface RecoveryStage {
  key: string
  title: string
  description: string
  state: StageState
  at?: string
  detail?: string
}

export type AttemptOutcome = 'COMPLETED' | 'EXPIRED' | 'REVOKED' | 'IN_PROGRESS'

export interface RecoveryAttempt {
  epochId: string
  trigger: string
  declaredAt: string
  endedAt?: string
  outcome: AttemptOutcome
  signatures: number
  note: string
}

export interface VoteRecord {
  peerId: PeerId
  status: VoteStatus
  at?: string
  digest?: string
  note: string
}

export type CapsuleStatus = 'KNOWN_GOOD' | 'WITNESS_QUORUM_LOST' | 'UNWITNESSED'

export interface CapsuleWitness {
  peerId: PeerId
  state: WitnessState
  signedAt: string
  note: string
}

export interface TrustCapsule {
  id: string
  status: CapsuleStatus
  hash: string
  workload: string
  imageDigest: string
  configDigest: string
  policyVersion: string
  createdAt: string
  witnesses: CapsuleWitness[]
}

export interface QuorumRule {
  label: string
  value: string
  note: string
}

export interface AuditEntry {
  seq: number
  at: string
  type: string
  actor: string
  hash: string
  prevHash: string
  linkVerified: boolean
}

export interface AuditChainStatus {
  status: 'VERIFIED' | 'BROKEN'
  entries: number
  headSeq: number
  headHash: string
  verifiedAt: string
  brokenLinks: number
  signer: string
}

export type SystemState = 'OPERATIONAL' | 'DEGRADED' | 'CRITICAL'

export interface SystemHealth {
  state: SystemState
  headline: string
  detail: string
}

export type IamState = 'HEALTHY' | 'COMPROMISED' | 'UNREACHABLE'

export interface IamStatus {
  state: IamState
  detectedAt: string
  lastProbeAt: string
  detail: string
  normalTokens: string
}

export interface EventVolumePoint {
  hour: string
  info: number
  warning: number
  critical: number
}

export interface IsolatedPeer {
  peerId: PeerId
  reason: string
  since: string
  action: string
  liftedBy: string
}
