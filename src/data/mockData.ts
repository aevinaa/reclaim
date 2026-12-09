/**
 * ─────────────────────────────────────────────────────────────────────────────
 *  RECLAIM — MOCK DATA
 * ─────────────────────────────────────────────────────────────────────────────
 *  Everything exported from this file is static, illustrative sample data for
 *  the prototype UI. None of it comes from a live system, and hashes / keys are
 *  produced by a non-cryptographic generator (see lib/mockHash.ts).
 *
 *  Scenario (one consistent story across every page, 09 Dec 2026, UTC):
 *    09:02  peer-3 signs two conflicting statements → quarantined (rogue peer)
 *    09:05  peer-5 stops answering heartbeats → network partition
 *    09:12  IAM health probe reports compromise → incident opened
 *    09:13  Recovery Epoch PHX-7F3A2C91 declared; peers 1, 2 and 4 sign → 3/5
 *    09:13  Epoch authorized; Trust Capsule re-checked (known good)
 *    09:13  Replayed vote from an earlier epoch rejected
 *    09:14  Scoped recovery credential issued; ledger:admin request refused
 *    09:14  Payment service restored; recovery completion in progress
 *
 *  To connect a backend, replace these exports with API responses of the same
 *  shapes (see src/types). Components never import anything else for data.
 * ─────────────────────────────────────────────────────────────────────────────
 */
import { mockHash } from '../lib/mockHash'
import type {
  ActivityEvent,
  AuditChainStatus,
  AuditEntry,
  EventVolumePoint,
  IamStatus,
  Incident,
  IsolatedPeer,
  Peer,
  PeerId,
  PeerLink,
  QuorumRule,
  RecoveryAttempt,
  RecoveryEpoch,
  RecoveryStage,
  SystemHealth,
  TrustCapsule,
  VoteRecord,
} from '../types'

export const DATA_SOURCE = {
  kind: 'mock' as const,
  label: 'Mock data',
  snapshotAt: '2026-12-09T09:15:00Z',
}

const day = '2026-12-09T'
const t = (hms: string) => `${day}${hms}Z`

/* ── Peers ──────────────────────────────────────────────────────────────── */

export const PEER_IDS: PeerId[] = ['peer-1', 'peer-2', 'peer-3', 'peer-4', 'peer-5']

export const peers: Peer[] = [
  {
    id: 'peer-1',
    short: 'P1',
    zone: 'zone-a / rack 2',
    address: '10.20.1.11:4001',
    nodeId: '12D3KooW' + mockHash('node-1', 44),
    publicKey: mockHash('peer-1-ed25519'),
    connection: 'ONLINE',
    identity: 'VERIFIED',
    eligible: true,
    eligibilityNote: 'Verified identity, reachable, not a party to the incident.',
    vote: 'APPROVED',
    voteAt: t('09:13:11'),
    lastChallengeAt: t('09:13:08'),
    challengeResult: 'PASS',
    latencyMs: 14,
    uptime: '18 d 6 h',
    witness: 'VALID',
    latencyHistory: [12, 13, 12, 15, 14, 13, 16, 14, 13, 15, 14, 14],
  },
  {
    id: 'peer-2',
    short: 'P2',
    zone: 'zone-b / rack 1',
    address: '10.20.2.12:4001',
    nodeId: '12D3KooW' + mockHash('node-2', 44),
    publicKey: mockHash('peer-2-ed25519'),
    connection: 'DEGRADED',
    identity: 'VERIFIED',
    eligible: true,
    eligibilityNote: 'Verified identity. Elevated latency to peer-4, still within limits.',
    vote: 'APPROVED',
    voteAt: t('09:13:14'),
    lastChallengeAt: t('09:13:08'),
    challengeResult: 'PASS',
    latencyMs: 96,
    uptime: '11 d 2 h',
    witness: 'VALID',
    latencyHistory: [18, 19, 22, 20, 31, 44, 58, 71, 88, 102, 94, 96],
  },
  {
    id: 'peer-3',
    short: 'P3',
    zone: 'zone-c / rack 4',
    address: '10.20.3.13:4001',
    nodeId: '12D3KooW' + mockHash('node-3', 44),
    publicKey: mockHash('peer-3-ed25519'),
    connection: 'ISOLATED',
    identity: 'QUARANTINED',
    eligible: false,
    eligibilityNote: 'Quarantined after equivocation. Only an explicit, audited reset can lift this.',
    vote: 'NOT_ELIGIBLE',
    lastChallengeAt: t('09:02:11'),
    challengeResult: 'FAIL',
    latencyMs: 21,
    uptime: '18 d 6 h',
    witness: 'INVALIDATED',
    latencyHistory: [16, 17, 15, 18, 16, 21, 19, 20, 22, 21, 20, 21],
  },
  {
    id: 'peer-4',
    short: 'P4',
    zone: 'zone-a / rack 5',
    address: '10.20.1.14:4001',
    nodeId: '12D3KooW' + mockHash('node-4', 44),
    publicKey: mockHash('peer-4-ed25519'),
    connection: 'ONLINE',
    identity: 'VERIFIED',
    eligible: true,
    eligibilityNote: 'Verified identity, reachable, not a party to the incident.',
    vote: 'APPROVED',
    voteAt: t('09:13:12'),
    lastChallengeAt: t('09:13:08'),
    challengeResult: 'PASS',
    latencyMs: 17,
    uptime: '18 d 6 h',
    witness: 'VALID',
    latencyHistory: [15, 16, 15, 17, 16, 18, 17, 16, 19, 18, 17, 17],
  },
  {
    id: 'peer-5',
    short: 'P5',
    zone: 'zone-d / rack 3',
    address: '10.20.4.15:4001',
    nodeId: '12D3KooW' + mockHash('node-5', 44),
    publicKey: mockHash('peer-5-ed25519'),
    connection: 'PARTITIONED',
    identity: 'VERIFIED',
    eligible: false,
    eligibilityNote: 'Unreachable since 09:05:30. Missed the recovery challenge window.',
    vote: 'NO_RESPONSE',
    lastChallengeAt: t('09:13:08'),
    challengeResult: 'TIMEOUT',
    latencyMs: null,
    uptime: '6 d 19 h',
    witness: 'VALID',
    latencyHistory: [24, 23, 26, 25, 27, null, null, null, null, null, null, null],
  },
]

export const peerById = (id: PeerId): Peer => peers.find((p) => p.id === id) as Peer

export const peerLinks: PeerLink[] = [
  { a: 'peer-1', b: 'peer-2', state: 'up', latencyMs: 19 },
  { a: 'peer-1', b: 'peer-4', state: 'up', latencyMs: 9 },
  { a: 'peer-2', b: 'peer-4', state: 'degraded', latencyMs: 182 },
  { a: 'peer-1', b: 'peer-3', state: 'blocked', latencyMs: null },
  { a: 'peer-2', b: 'peer-3', state: 'blocked', latencyMs: null },
  { a: 'peer-3', b: 'peer-4', state: 'blocked', latencyMs: null },
  { a: 'peer-3', b: 'peer-5', state: 'blocked', latencyMs: null },
  { a: 'peer-1', b: 'peer-5', state: 'down', latencyMs: null },
  { a: 'peer-2', b: 'peer-5', state: 'down', latencyMs: null },
  { a: 'peer-4', b: 'peer-5', state: 'down', latencyMs: null },
]

/* ── System / IAM ───────────────────────────────────────────────────────── */

export const systemHealth: SystemHealth = {
  state: 'DEGRADED',
  headline: 'Degraded — recovery in progress',
  detail: 'IAM is untrusted. Access decisions are running under Recovery Epoch PHX-7F3A2C91.',
}

export const iamStatus: IamStatus = {
  state: 'COMPROMISED',
  detectedAt: t('09:12:47'),
  lastProbeAt: t('09:14:58'),
  detail: 'Health probe reports issuer key mismatch. Tokens it signs are not trusted.',
  normalTokens: 'Suspended for workloads covered by the active recovery',
}

/* ── Recovery ───────────────────────────────────────────────────────────── */

export const currentEpoch: RecoveryEpoch = {
  id: 'PHX-7F3A2C91',
  incidentId: 'INC-1A7E44C0',
  state: 'ACTIVE',
  declaredAt: t('09:13:05'),
  expiresAt: t('09:23:05'),
  maxLifetimeMinutes: 10,
  threshold: 3,
  totalPeers: 5,
  credentialTtlSeconds: 60,
  snapshotHash: mockHash('capsule-payment-api-v14'),
  issuerKey: mockHash('ephemeral-issuer-PHX-7F3A2C91'),
  workload: 'payment-api',
  scope: ['ledger:read', 'ledger:write'],
}

export const votes: VoteRecord[] = [
  { peerId: 'peer-1', status: 'APPROVED', at: t('09:13:11'), digest: mockHash('vote-1-PHX-7F3A2C91'), note: 'Ed25519 signature verified' },
  { peerId: 'peer-4', status: 'APPROVED', at: t('09:13:12'), digest: mockHash('vote-4-PHX-7F3A2C91'), note: 'Ed25519 signature verified' },
  { peerId: 'peer-2', status: 'APPROVED', at: t('09:13:14'), digest: mockHash('vote-2-PHX-7F3A2C91'), note: 'Ed25519 signature verified' },
  { peerId: 'peer-5', status: 'NO_RESPONSE', note: 'Partitioned; challenge timed out' },
  { peerId: 'peer-3', status: 'NOT_ELIGIBLE', note: 'Quarantined; vote would be refused' },
]

export const recoveryStages: RecoveryStage[] = [
  {
    key: 'detect',
    title: 'Incident detection',
    description: 'IAM health probe reports the issuer as compromised.',
    state: 'complete',
    at: t('09:12:47'),
    detail: 'INC-1A7E44C0 opened. Normal IAM tokens for payment-api are treated as untrusted.',
  },
  {
    key: 'initiate',
    title: 'Recovery initiation',
    description: 'Recovery Epoch declared with a 10-minute maximum lifetime.',
    state: 'complete',
    at: t('09:13:05'),
    detail: 'PHX-7F3A2C91 bound to Trust Capsule snapshot and an ephemeral issuer key.',
  },
  {
    key: 'verify-peers',
    title: 'Peer verification',
    description: 'Fresh Ed25519 challenge sent to all five peers.',
    state: 'complete',
    at: t('09:13:08'),
    detail: 'peer-1, peer-2, peer-4 passed. peer-5 timed out. peer-3 excluded (quarantined).',
  },
  {
    key: 'votes',
    title: 'Vote collection',
    description: 'Eligible peers independently check the request and sign.',
    state: 'complete',
    at: t('09:13:14'),
    detail: 'Signatures from peer-1 (09:13:11), peer-4 (09:13:12), peer-2 (09:13:14).',
  },
  {
    key: 'quorum',
    title: 'Quorum achievement',
    description: '3 of 5 independent signatures required.',
    state: 'complete',
    at: t('09:13:14'),
    detail: 'Threshold met with exactly 3 signatures. No self-approval possible.',
  },
  {
    key: 'authorize',
    title: 'Recovery Epoch authorization',
    description: 'Epoch moves to ACTIVE; scoped credentials may be issued.',
    state: 'complete',
    at: t('09:13:15'),
    detail: 'Scope: payment-api → ledger:read, ledger:write. Credential TTL 60 s.',
  },
  {
    key: 'trust',
    title: 'Trust verification',
    description: 'Trust Capsule re-checked against current witness trust.',
    state: 'complete',
    at: t('09:13:20'),
    detail: 'Known good with 4 valid witnesses. peer-3 witness invalidated.',
  },
  {
    key: 'complete',
    title: 'Recovery completion',
    description: 'Service restored; awaiting IAM re-key and epoch burn.',
    state: 'active',
    at: t('09:14:35'),
    detail: 'payment-api → ledger requests succeeding with recovery credentials.',
  },
]

export const recoveryAttempts: RecoveryAttempt[] = [
  {
    epochId: 'PHX-7F3A2C91',
    trigger: 'IAM compromise (INC-1A7E44C0)',
    declaredAt: t('09:13:05'),
    outcome: 'IN_PROGRESS',
    signatures: 3,
    note: 'Current epoch. Expires 09:23:05 UTC unless burned earlier.',
  },
  {
    epochId: 'PHX-9C02D5E1',
    trigger: 'Scheduled recovery drill',
    declaredAt: '2026-12-03T14:40:02Z',
    endedAt: '2026-12-03T14:50:02Z',
    outcome: 'EXPIRED',
    signatures: 2,
    note: 'Only 2 of 5 signatures before the 10-minute window closed. No credentials issued.',
  },
  {
    epochId: 'PHX-4D81B3A6',
    trigger: 'IAM signing outage drill',
    declaredAt: '2026-12-01T10:05:44Z',
    endedAt: '2026-12-01T10:07:19Z',
    outcome: 'REVOKED',
    signatures: 3,
    note: 'Authorized, then revoked when a signing peer was quarantined (SIGNER_QUARANTINED).',
  },
  {
    epochId: 'PHX-1B44E07D',
    trigger: 'IAM certificate expiry',
    declaredAt: '2026-11-28T16:21:09Z',
    endedAt: '2026-11-28T16:27:41Z',
    outcome: 'COMPLETED',
    signatures: 4,
    note: 'Service restored; epoch burned by operator after IAM was re-keyed.',
  },
]

/* ── Incidents ──────────────────────────────────────────────────────────── */

export const incidents: Incident[] = [
  {
    id: 'INC-1A7E44C0',
    title: 'IAM compromise detected',
    category: 'Identity',
    severity: 'CRITICAL',
    status: 'INVESTIGATING',
    detectedAt: t('09:12:47'),
    updatedAt: t('09:14:35'),
    components: ['IAM service', 'payment-api', 'ledger-service'],
    source: 'IAM health monitor',
    summary:
      'The IAM health probe reported an issuer key mismatch. Tokens signed by IAM can no longer be trusted for access decisions.',
    response:
      'Recovery Epoch PHX-7F3A2C91 authorized by 3 of 5 peers. payment-api runs on short-lived, scoped recovery credentials; normal IAM tokens are refused for covered workloads.',
    epochId: 'PHX-7F3A2C91',
    history: [
      { at: t('09:12:47'), actor: 'iam-monitor', message: 'IAM status changed HEALTHY → COMPROMISED.' },
      { at: t('09:13:05'), actor: 'operator', message: 'Recovery Epoch PHX-7F3A2C91 declared (TTL 10 min).' },
      { at: t('09:13:14'), actor: 'quorum', message: 'Quorum reached with 3 of 5 signatures.' },
      { at: t('09:14:02'), actor: 'recovery-issuer', message: 'Scoped credential issued to payment-api (TTL 60 s).' },
      { at: t('09:14:35'), actor: 'payment-api', message: 'Ledger write succeeded under recovery credential.' },
    ],
  },
  {
    id: 'INC-3D9A71F2',
    title: 'Rogue peer: conflicting signatures from peer-3',
    category: 'Peer integrity',
    severity: 'HIGH',
    status: 'CONTAINED',
    detectedAt: t('09:02:11'),
    updatedAt: t('09:02:14'),
    components: ['peer-3', 'Trust Capsule', 'Mesh gater'],
    source: 'Trust engine',
    summary:
      'peer-3 signed two different capsule witness statements for the same snapshot (equivocation). Its identity proof failed on re-challenge.',
    response:
      'peer-3 quarantined and isolated from the mesh. Its capsule witness was invalidated; 4 valid witnesses remain, so the capsule stays known good.',
    peerId: 'peer-3',
    history: [
      { at: t('09:02:11'), actor: 'trust-engine', message: 'Equivocation detected: two signatures over different statements.' },
      { at: t('09:02:11'), actor: 'trust-engine', message: 'peer-3 marked SUSPECT; re-challenge failed.' },
      { at: t('09:02:12'), actor: 'trust-engine', message: 'peer-3 QUARANTINED.' },
      { at: t('09:02:13'), actor: 'trust-policy', message: 'peer-3 capsule witness invalidated (4 valid remain).' },
      { at: t('09:02:14'), actor: 'mesh-gater', message: 'Inbound and outbound links to peer-3 blocked.' },
    ],
  },
  {
    id: 'INC-6E13B9A5',
    title: 'Replay attempt: stale epoch vote',
    category: 'Protocol',
    severity: 'MEDIUM',
    status: 'RESOLVED',
    detectedAt: t('09:13:41'),
    updatedAt: t('09:13:41'),
    components: ['Quorum collector', 'Replay guard'],
    source: 'Quorum collector',
    summary:
      'A previously captured vote signed by peer-2 for epoch PHX-9C02D5E1 was resubmitted against PHX-7F3A2C91.',
    response:
      'Rejected. The signature is bound to the earlier epoch and nonce, so it does not verify for the current request. No state changed.',
    epochId: 'PHX-7F3A2C91',
    peerId: 'peer-2',
    history: [
      { at: t('09:13:41'), actor: 'quorum', message: 'Vote received claiming peer-2 for PHX-7F3A2C91.' },
      { at: t('09:13:41'), actor: 'replay-guard', message: 'Nonce already seen; signature bound to PHX-9C02D5E1.' },
      { at: t('09:13:41'), actor: 'quorum', message: 'Vote rejected; tally unchanged at 3/5.' },
    ],
  },
  {
    id: 'INC-5B20C8E7',
    title: 'Network partition: peer-5 unreachable',
    category: 'Availability',
    severity: 'HIGH',
    status: 'OPEN',
    detectedAt: t('09:05:30'),
    updatedAt: t('09:13:08'),
    components: ['peer-5', 'Mesh network'],
    source: 'Mesh heartbeat',
    summary: 'peer-5 missed three consecutive heartbeats and is not reachable from any other peer.',
    response:
      'peer-5 excluded from the current vote. Identity is still verified; it will rejoin after a fresh challenge once connectivity returns.',
    peerId: 'peer-5',
    history: [
      { at: t('09:05:30'), actor: 'mesh', message: 'Third consecutive heartbeat missed from peer-5.' },
      { at: t('09:05:31'), actor: 'coordinator', message: 'peer-5 marked PARTITIONED.' },
      { at: t('09:13:08'), actor: 'coordinator', message: 'Recovery challenge to peer-5 timed out.' },
    ],
  },
  {
    id: 'INC-8C47D2B1',
    title: 'Excess privilege request: ledger:admin',
    category: 'Authorization',
    severity: 'MEDIUM',
    status: 'RESOLVED',
    detectedAt: t('09:14:20'),
    updatedAt: t('09:14:20'),
    components: ['recovery-issuer', 'payment-api'],
    source: 'Recovery issuer',
    summary: 'payment-api requested ledger:admin during recovery. The epoch only authorizes ledger:read and ledger:write.',
    response: 'Request refused. No credential issued for the extra scope. Event recorded in the audit chain.',
    epochId: 'PHX-7F3A2C91',
    history: [
      { at: t('09:14:20'), actor: 'payment-api', message: 'Credential requested with scope ledger:admin.' },
      { at: t('09:14:20'), actor: 'recovery-issuer', message: 'Scope outside the epoch authorization; refused.' },
    ],
  },
  {
    id: 'INC-2F60A9D3',
    title: 'Heartbeat jitter on peer-2',
    category: 'Availability',
    severity: 'LOW',
    status: 'RESOLVED',
    detectedAt: '2026-12-08T22:41:09Z',
    updatedAt: '2026-12-08T22:47:30Z',
    components: ['peer-2'],
    source: 'Mesh heartbeat',
    summary: 'Heartbeat interval from peer-2 varied by more than 2 s for six minutes.',
    response: 'Cleared on its own. No missed challenges; peer-2 remained verified.',
    peerId: 'peer-2',
    history: [
      { at: '2026-12-08T22:41:09Z', actor: 'mesh', message: 'Heartbeat jitter above threshold.' },
      { at: '2026-12-08T22:47:30Z', actor: 'mesh', message: 'Heartbeat interval back to normal.' },
    ],
  },
]

/* ── Activity / security events (newest first) ──────────────────────────── */

export const events: ActivityEvent[] = [
  { id: 'ev-30', at: t('09:14:58'), severity: 'WARNING', type: 'IAM_PROBE', category: 'identity', actor: 'iam-monitor', message: 'IAM still reports COMPROMISED; recovery remains in effect.', incidentId: 'INC-1A7E44C0' },
  { id: 'ev-29', at: t('09:14:35'), severity: 'SUCCESS', type: 'SERVICE_RESTORED', category: 'service', actor: 'payment-api', message: 'Ledger write succeeded under recovery credential.', incidentId: 'INC-1A7E44C0' },
  { id: 'ev-28', at: t('09:14:20'), severity: 'WARNING', type: 'CREDENTIAL_REJECTED', category: 'security', actor: 'recovery-issuer', message: 'payment-api requested ledger:admin; outside epoch scope.', incidentId: 'INC-8C47D2B1' },
  { id: 'ev-27', at: t('09:14:02'), severity: 'INFO', type: 'CREDENTIAL_ISSUED', category: 'recovery', actor: 'recovery-issuer', message: 'payment-api → ledger:read, ledger:write (TTL 60 s).', incidentId: 'INC-1A7E44C0' },
  { id: 'ev-26', at: t('09:13:41'), severity: 'WARNING', type: 'VOTE_REPLAY_REJECTED', category: 'security', actor: 'replay-guard', message: 'Replayed peer-2 vote from PHX-9C02D5E1 rejected.', peerId: 'peer-2', incidentId: 'INC-6E13B9A5' },
  { id: 'ev-25', at: t('09:13:20'), severity: 'SUCCESS', type: 'CAPSULE_TRUSTED', category: 'security', actor: 'trust-policy', message: 'Trust Capsule known good with 4 valid witnesses.' },
  { id: 'ev-24', at: t('09:13:15'), severity: 'SUCCESS', type: 'EPOCH_ACTIVE', category: 'recovery', actor: 'quorum', message: 'PHX-7F3A2C91 authorized and ACTIVE.', incidentId: 'INC-1A7E44C0' },
  { id: 'ev-23', at: t('09:13:14'), severity: 'SUCCESS', type: 'QUORUM_REACHED', category: 'recovery', actor: 'quorum', message: '3 of 5 signatures collected for PHX-7F3A2C91.', incidentId: 'INC-1A7E44C0' },
  { id: 'ev-22', at: t('09:13:14'), severity: 'INFO', type: 'VOTE_SIGNED', category: 'recovery', actor: 'peer-2', message: 'peer-2 signed PHX-7F3A2C91.', peerId: 'peer-2' },
  { id: 'ev-21', at: t('09:13:12'), severity: 'INFO', type: 'VOTE_SIGNED', category: 'recovery', actor: 'peer-4', message: 'peer-4 signed PHX-7F3A2C91.', peerId: 'peer-4' },
  { id: 'ev-20', at: t('09:13:11'), severity: 'INFO', type: 'VOTE_SIGNED', category: 'recovery', actor: 'peer-1', message: 'peer-1 signed PHX-7F3A2C91.', peerId: 'peer-1' },
  { id: 'ev-19', at: t('09:13:08'), severity: 'WARNING', type: 'CHALLENGE_TIMEOUT', category: 'peer', actor: 'coordinator', message: 'peer-5 did not answer the recovery challenge.', peerId: 'peer-5', incidentId: 'INC-5B20C8E7' },
  { id: 'ev-18', at: t('09:13:08'), severity: 'SUCCESS', type: 'PEER_VERIFIED', category: 'peer', actor: 'coordinator', message: 'peer-4 passed Ed25519 challenge.', peerId: 'peer-4' },
  { id: 'ev-17', at: t('09:13:08'), severity: 'SUCCESS', type: 'PEER_VERIFIED', category: 'peer', actor: 'coordinator', message: 'peer-2 passed Ed25519 challenge.', peerId: 'peer-2' },
  { id: 'ev-16', at: t('09:13:08'), severity: 'SUCCESS', type: 'PEER_VERIFIED', category: 'peer', actor: 'coordinator', message: 'peer-1 passed Ed25519 challenge.', peerId: 'peer-1' },
  { id: 'ev-15', at: t('09:13:05'), severity: 'INFO', type: 'EPOCH_DECLARED', category: 'recovery', actor: 'operator', message: 'Recovery Epoch PHX-7F3A2C91 declared (TTL 10 min).', incidentId: 'INC-1A7E44C0' },
  { id: 'ev-14', at: t('09:12:47'), severity: 'CRITICAL', type: 'IAM_STATUS_CHANGED', category: 'identity', actor: 'iam-monitor', message: 'IAM status HEALTHY → COMPROMISED.', incidentId: 'INC-1A7E44C0' },
  { id: 'ev-13', at: t('09:05:31'), severity: 'WARNING', type: 'PEER_PARTITIONED', category: 'peer', actor: 'coordinator', message: 'peer-5 marked PARTITIONED.', peerId: 'peer-5', incidentId: 'INC-5B20C8E7' },
  { id: 'ev-12', at: t('09:05:30'), severity: 'WARNING', type: 'HEARTBEAT_MISSED', category: 'peer', actor: 'mesh', message: 'Third consecutive heartbeat missed from peer-5.', peerId: 'peer-5', incidentId: 'INC-5B20C8E7' },
  { id: 'ev-11', at: t('09:04:51'), severity: 'SUCCESS', type: 'PEER_VERIFIED', category: 'peer', actor: 'coordinator', message: 'peer-5 passed routine challenge.', peerId: 'peer-5' },
  { id: 'ev-10', at: t('09:02:14'), severity: 'WARNING', type: 'PEER_ISOLATED', category: 'security', actor: 'mesh-gater', message: 'Mesh links to peer-3 blocked.', peerId: 'peer-3', incidentId: 'INC-3D9A71F2' },
  { id: 'ev-09', at: t('09:02:13'), severity: 'WARNING', type: 'CAPSULE_WITNESS_INVALIDATED', category: 'security', actor: 'trust-policy', message: 'peer-3 witness removed from Trust Capsule.', peerId: 'peer-3', incidentId: 'INC-3D9A71F2' },
  { id: 'ev-08', at: t('09:02:12'), severity: 'CRITICAL', type: 'PEER_QUARANTINED', category: 'security', actor: 'trust-engine', message: 'peer-3 quarantined after equivocation.', peerId: 'peer-3', incidentId: 'INC-3D9A71F2' },
  { id: 'ev-07', at: t('09:02:11'), severity: 'WARNING', type: 'EQUIVOCATION_DETECTED', category: 'security', actor: 'trust-engine', message: 'peer-3 signed two conflicting witness statements.', peerId: 'peer-3', incidentId: 'INC-3D9A71F2' },
  { id: 'ev-06', at: t('08:57:40'), severity: 'SUCCESS', type: 'PEER_VERIFIED', category: 'peer', actor: 'coordinator', message: 'peer-3 passed routine challenge.', peerId: 'peer-3' },
  { id: 'ev-05', at: t('08:57:40'), severity: 'SUCCESS', type: 'PEER_VERIFIED', category: 'peer', actor: 'coordinator', message: 'peer-1 passed routine challenge.', peerId: 'peer-1' },
  { id: 'ev-04', at: t('08:45:00'), severity: 'INFO', type: 'AUDIT_VERIFIED', category: 'audit', actor: 'audit', message: 'Audit chain verified (1,258 entries).' },
  { id: 'ev-03', at: t('08:30:12'), severity: 'INFO', type: 'CAPSULE_REWITNESSED', category: 'security', actor: 'quorum', message: 'Trust Capsule re-witnessed by all 5 peers.' },
]

export const eventsForPeer = (id: PeerId) => events.filter((e) => e.peerId === id)

/** Event volume for the 12 hours up to the snapshot (mock series). */
export const eventVolume: EventVolumePoint[] = [
  { hour: '22:00', info: 14, warning: 1, critical: 0 },
  { hour: '23:00', info: 12, warning: 0, critical: 0 },
  { hour: '00:00', info: 11, warning: 0, critical: 0 },
  { hour: '01:00', info: 10, warning: 0, critical: 0 },
  { hour: '02:00', info: 10, warning: 1, critical: 0 },
  { hour: '03:00', info: 9, warning: 0, critical: 0 },
  { hour: '04:00', info: 11, warning: 0, critical: 0 },
  { hour: '05:00', info: 12, warning: 0, critical: 0 },
  { hour: '06:00', info: 13, warning: 0, critical: 0 },
  { hour: '07:00', info: 15, warning: 1, critical: 0 },
  { hour: '08:00', info: 18, warning: 0, critical: 0 },
  { hour: '09:00', info: 22, warning: 9, critical: 2 },
]

/* ── Security ───────────────────────────────────────────────────────────── */

export const trustCapsule: TrustCapsule = {
  id: 'CAP-PAYAPI-V14',
  status: 'KNOWN_GOOD',
  hash: currentEpoch.snapshotHash,
  workload: 'payment-api',
  imageDigest: 'sha256:' + mockHash('payment-api-image-v14'),
  configDigest: 'sha256:' + mockHash('payment-api-config-v14'),
  policyVersion: 'policy v14 (ledger:read, ledger:write)',
  createdAt: t('08:30:12'),
  witnesses: [
    { peerId: 'peer-1', state: 'VALID', signedAt: t('08:30:10'), note: 'Signer verified' },
    { peerId: 'peer-2', state: 'VALID', signedAt: t('08:30:11'), note: 'Signer verified' },
    { peerId: 'peer-3', state: 'INVALIDATED', signedAt: t('08:30:11'), note: 'Signer quarantined 09:02:12' },
    { peerId: 'peer-4', state: 'VALID', signedAt: t('08:30:10'), note: 'Signer verified' },
    { peerId: 'peer-5', state: 'VALID', signedAt: t('08:30:12'), note: 'Signer verified; currently partitioned' },
  ],
}

export const quorumRules: QuorumRule[] = [
  { label: 'Recovery threshold', value: '3 of 5 peers', note: 'Independent Ed25519 signatures over the same request.' },
  { label: 'Signer eligibility', value: 'Verified and reachable', note: 'Suspect, quarantined or revoked peers cannot sign.' },
  { label: 'Self-approval', value: 'Not permitted', note: 'A peer cannot approve a recovery that concerns itself.' },
  { label: 'Votes per peer', value: '1 per epoch', note: 'Each signature is bound to one epoch and nonce.' },
  { label: 'Max epoch lifetime', value: '10 minutes', note: 'Epochs expire automatically; they can be burned earlier.' },
  { label: 'Credential lifetime', value: '≤ 120 s', note: 'Current epoch issues 60-second credentials.' },
  { label: 'Capsule witnesses', value: '≥ 3 valid', note: 'Below this, recovery stops and credentials are refused.' },
]

export const isolatedPeers: IsolatedPeer[] = [
  {
    peerId: 'peer-3',
    reason: 'Quarantined: equivocation (two conflicting signatures)',
    since: t('09:02:12'),
    action: 'Mesh links blocked; capsule witness invalidated; cannot vote',
    liftedBy: 'Explicit, audited reset only',
  },
  {
    peerId: 'peer-5',
    reason: 'Partitioned: missed heartbeats and recovery challenge',
    since: t('09:05:31'),
    action: 'Excluded from current vote; identity still verified',
    liftedBy: 'Reconnection plus a fresh identity challenge',
  },
]

const auditTypes: [string, string, string][] = [
  ['09:14:58', 'IAM_PROBE', 'iam-monitor'],
  ['09:14:35', 'SERVICE_RESTORED', 'payment-api'],
  ['09:14:20', 'CREDENTIAL_REJECTED', 'recovery-issuer'],
  ['09:14:02', 'CREDENTIAL_ISSUED', 'recovery-issuer'],
  ['09:13:41', 'VOTE_REPLAY_REJECTED', 'replay-guard'],
  ['09:13:20', 'CAPSULE_TRUSTED', 'trust-policy'],
  ['09:13:15', 'EPOCH_ACTIVE', 'quorum'],
  ['09:13:14', 'QUORUM_REACHED', 'quorum'],
  ['09:13:14', 'VOTE_SIGNED', 'peer-2'],
  ['09:13:12', 'VOTE_SIGNED', 'peer-4'],
  ['09:13:11', 'VOTE_SIGNED', 'peer-1'],
  ['09:13:05', 'EPOCH_DECLARED', 'operator'],
]

const HEAD_SEQ = 1284

export const auditEntries: AuditEntry[] = auditTypes.map(([time, type, actor], i) => {
  const seq = HEAD_SEQ - i
  return {
    seq,
    at: t(time),
    type,
    actor,
    hash: mockHash(`audit-${seq}`),
    prevHash: mockHash(`audit-${seq - 1}`),
    linkVerified: true,
  }
})

export const auditChain: AuditChainStatus = {
  status: 'VERIFIED',
  entries: HEAD_SEQ,
  headSeq: HEAD_SEQ,
  headHash: mockHash(`audit-${HEAD_SEQ}`),
  verifiedAt: t('09:15:00'),
  brokenLinks: 0,
  signer: 'audit key ' + mockHash('audit-signer', 16),
}
