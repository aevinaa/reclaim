/**
 * DEMO SIMULATIONS — local, in-browser only.
 *
 * These scenarios run a small deterministic model of RECLAIM's rules against a
 * private sandbox state held in React. They do not execute attacks, contact a
 * backend, or change the mock "live" snapshot shown on other pages.
 */
import { PEER_IDS } from './mockData'
import type { CapsuleStatus, EventSeverity, PeerId } from '../types'

export type SimConnection = 'ONLINE' | 'OFFLINE' | 'PARTITIONED' | 'ISOLATED'
export type SimIdentity = 'VERIFIED' | 'QUARANTINED'

export interface SandboxPeer {
  connection: SimConnection
  identity: SimIdentity
  witness: boolean
}

export interface SandboxEpoch {
  id: string
  state: 'PENDING' | 'ACTIVE' | 'REVOKED'
  signers: PeerId[]
}

export interface SandboxState {
  iam: 'HEALTHY' | 'COMPROMISED'
  peers: Record<PeerId, SandboxPeer>
  epoch: SandboxEpoch | null
  capsule: CapsuleStatus
}

export type SimOutcome =
  | 'RECOVERED'
  | 'STALLED'
  | 'DETECTED'
  | 'CONTAINED'
  | 'BLOCKED'
  | 'DEGRADED'
  | 'RESTORED'
  | 'REJECTED'

export interface SimStep {
  severity: EventSeverity
  type: string
  actor: string
  message: string
}

export interface SimFact {
  label: string
  value: string
}

export interface SimRun {
  outcome: SimOutcome
  headline: string
  steps: SimStep[]
  facts: SimFact[]
  next: SandboxState
}

/** Which peers a scenario can target; null = no target. */
export type TargetKind = 'online' | 'restorable' | 'not-quarantined' | null

export interface Scenario {
  id: string
  name: string
  description: string
  expected: string
  components: string[]
  target: TargetKind
  run: (state: SandboxState, target: PeerId | null) => SimRun
}

export const THRESHOLD = 3

export function initialSandbox(): SandboxState {
  const peers = {} as Record<PeerId, SandboxPeer>
  for (const id of PEER_IDS) peers[id] = { connection: 'ONLINE', identity: 'VERIFIED', witness: true }
  return { iam: 'HEALTHY', peers, epoch: null, capsule: 'KNOWN_GOOD' }
}

export function eligiblePeers(s: SandboxState): PeerId[] {
  return PEER_IDS.filter((id) => s.peers[id].connection === 'ONLINE' && s.peers[id].identity === 'VERIFIED')
}

export function validWitnesses(s: SandboxState): number {
  return PEER_IDS.filter((id) => s.peers[id].witness && s.peers[id].identity === 'VERIFIED').length
}

export function targetsFor(kind: TargetKind, s: SandboxState): PeerId[] {
  switch (kind) {
    case 'online':
      return PEER_IDS.filter((id) => s.peers[id].connection === 'ONLINE')
    case 'restorable':
      return PEER_IDS.filter((id) => s.peers[id].connection !== 'ONLINE')
    case 'not-quarantined':
      return PEER_IDS.filter((id) => s.peers[id].identity !== 'QUARANTINED')
    default:
      return []
  }
}

const clone = (s: SandboxState): SandboxState => structuredClone(s)

function newEpochId(): string {
  const hex = '0123456789ABCDEF'
  let id = ''
  for (let i = 0; i < 8; i++) id += hex[Math.floor(Math.random() * 16)]
  return `PHX-${id}`
}

function capsuleFor(s: SandboxState): CapsuleStatus {
  return validWitnesses(s) >= THRESHOLD ? 'KNOWN_GOOD' : 'WITNESS_QUORUM_LOST'
}

function quorumCheck(s: SandboxState, steps: SimStep[]) {
  const n = eligiblePeers(s).length
  if (n < THRESHOLD) {
    steps.push({
      severity: 'WARNING',
      type: 'QUORUM_AT_RISK',
      actor: 'coordinator',
      message: `Only ${n} eligible peer${n === 1 ? '' : 's'} remain. A new recovery could not reach the ${THRESHOLD}-of-5 threshold.`,
    })
  } else {
    steps.push({
      severity: 'INFO',
      type: 'QUORUM_REACHABLE',
      actor: 'coordinator',
      message: `${n} eligible peers remain; the ${THRESHOLD}-of-5 threshold is still reachable.`,
    })
  }
}

const epochLabel = (s: SandboxState) => (s.epoch ? `${s.epoch.id} (${s.epoch.state})` : 'None')

/* ── Scenarios ──────────────────────────────────────────────────────────── */

const iamCompromise: Scenario = {
  id: 'iam-compromise',
  name: 'IAM compromise',
  description:
    'The central IAM reports that its issuer key can no longer be trusted. Every token it signs becomes suspect, so normal access decisions stop being reliable.',
  expected:
    'RECLAIM detects the change, declares a Recovery Epoch and challenges all peers. If at least 3 eligible peers sign and the Trust Capsule is known good, scoped short-lived credentials are issued. Otherwise recovery stalls and nothing is issued.',
  components: ['IAM service', 'Coordinator', 'All peers', 'Trust Capsule', 'Recovery issuer'],
  target: null,
  run(state) {
    const s = clone(state)
    const steps: SimStep[] = []
    if (s.iam === 'COMPROMISED') {
      steps.push({ severity: 'WARNING', type: 'IAM_PROBE', actor: 'iam-monitor', message: 'IAM already reports COMPROMISED.' })
    } else {
      steps.push({ severity: 'CRITICAL', type: 'IAM_STATUS_CHANGED', actor: 'iam-monitor', message: 'IAM health probe: HEALTHY → COMPROMISED.' })
      s.iam = 'COMPROMISED'
    }
    if (s.epoch?.state === 'ACTIVE') {
      steps.push({ severity: 'INFO', type: 'EPOCH_ALREADY_ACTIVE', actor: 'coordinator', message: `${s.epoch.id} is already active; no new epoch declared.` })
      return {
        outcome: 'DETECTED',
        headline: 'Compromise detected; the existing Recovery Epoch continues to cover the workload.',
        steps,
        facts: [
          { label: 'IAM', value: 'COMPROMISED' },
          { label: 'Recovery Epoch', value: epochLabel(s) },
        ],
        next: s,
      }
    }

    if (capsuleFor(s) !== 'KNOWN_GOOD') {
      s.capsule = capsuleFor(s)
      steps.push({
        severity: 'CRITICAL',
        type: 'RECOVERY_REFUSED',
        actor: 'trust-policy',
        message: `Trust Capsule has only ${validWitnesses(s)} valid witnesses (needs ${THRESHOLD}). No known-good reference; recovery refused.`,
      })
      return {
        outcome: 'STALLED',
        headline: 'Recovery refused: there is no trusted reference to recover to.',
        steps,
        facts: [
          { label: 'IAM', value: 'COMPROMISED' },
          { label: 'Valid capsule witnesses', value: `${validWitnesses(s)} / 5` },
          { label: 'Credentials issued', value: 'None' },
        ],
        next: s,
      }
    }

    const epoch: SandboxEpoch = { id: newEpochId(), state: 'PENDING', signers: [] }
    s.epoch = epoch
    steps.push({ severity: 'INFO', type: 'EPOCH_DECLARED', actor: 'coordinator', message: `Recovery Epoch ${epoch.id} declared (max lifetime 10 min).` })

    for (const id of PEER_IDS) {
      const p = s.peers[id]
      if (p.identity === 'QUARANTINED') {
        steps.push({ severity: 'WARNING', type: 'PEER_EXCLUDED', actor: 'coordinator', message: `${id} excluded: quarantined peers cannot vote.` })
      } else if (p.connection !== 'ONLINE') {
        steps.push({ severity: 'WARNING', type: 'CHALLENGE_TIMEOUT', actor: 'coordinator', message: `${id} did not answer the challenge (${p.connection.toLowerCase()}).` })
      } else {
        steps.push({ severity: 'SUCCESS', type: 'PEER_VERIFIED', actor: 'coordinator', message: `${id} passed a fresh Ed25519 challenge.` })
      }
    }
    for (const id of eligiblePeers(s)) {
      epoch.signers.push(id)
      steps.push({ severity: 'INFO', type: 'VOTE_SIGNED', actor: id, message: `${id} checked the request independently and signed ${epoch.id}.` })
    }

    const n = epoch.signers.length
    if (n >= THRESHOLD) {
      epoch.state = 'ACTIVE'
      steps.push({ severity: 'SUCCESS', type: 'QUORUM_REACHED', actor: 'quorum', message: `${n} of 5 signatures collected (threshold ${THRESHOLD}).` })
      steps.push({ severity: 'SUCCESS', type: 'EPOCH_ACTIVE', actor: 'quorum', message: `${epoch.id} authorized.` })
      steps.push({ severity: 'INFO', type: 'CREDENTIAL_ISSUED', actor: 'recovery-issuer', message: 'payment-api → ledger:read, ledger:write (TTL 60 s).' })
      return {
        outcome: 'RECOVERED',
        headline: `Quorum reached with ${n} of 5 signatures. Recovery Epoch authorized.`,
        steps,
        facts: [
          { label: 'IAM', value: 'COMPROMISED' },
          { label: 'Eligible peers', value: `${eligiblePeers(s).length} / 5` },
          { label: 'Signatures', value: `${n} (threshold ${THRESHOLD})` },
          { label: 'Recovery Epoch', value: `${epoch.id} (ACTIVE)` },
          { label: 'Credentials issued', value: 'Scoped, 60 s TTL' },
        ],
        next: s,
      }
    }
    steps.push({
      severity: 'WARNING',
      type: 'QUORUM_NOT_REACHED',
      actor: 'quorum',
      message: `Only ${n} of 5 signatures; threshold is ${THRESHOLD}. No credentials issued.`,
    })
    return {
      outcome: 'STALLED',
      headline: `Quorum not reachable: ${n} eligible peer${n === 1 ? '' : 's'}. The system fails closed.`,
      steps,
      facts: [
        { label: 'IAM', value: 'COMPROMISED' },
        { label: 'Signatures', value: `${n} (threshold ${THRESHOLD})` },
        { label: 'Recovery Epoch', value: `${epoch.id} (PENDING)` },
        { label: 'Credentials issued', value: 'None' },
      ],
      next: s,
    }
  },
}

const roguePeer: Scenario = {
  id: 'rogue-peer',
  name: 'Rogue peer',
  description:
    'A peer behaves maliciously by signing two conflicting statements for the same request (equivocation), trying to split the quorum.',
  expected:
    'The conflicting signatures are detected and the peer is quarantined and cut off from the mesh. Its capsule witness is invalidated. If it had signed the active epoch, that epoch is revoked.',
  components: ['Target peer', 'Trust engine', 'Mesh gater', 'Trust Capsule', 'Active epoch'],
  target: 'not-quarantined',
  run(state, target) {
    const id = target as PeerId
    const s = clone(state)
    const steps: SimStep[] = [
      { severity: 'WARNING', type: 'EQUIVOCATION_DETECTED', actor: 'trust-engine', message: `${id} signed two different statements for the same snapshot.` },
      { severity: 'WARNING', type: 'PEER_SUSPECT', actor: 'trust-engine', message: `${id} marked SUSPECT; re-challenge failed.` },
      { severity: 'CRITICAL', type: 'PEER_QUARANTINED', actor: 'trust-engine', message: `${id} QUARANTINED.` },
    ]
    s.peers[id].identity = 'QUARANTINED'
    s.peers[id].connection = 'ISOLATED'
    if (s.peers[id].witness) {
      s.peers[id].witness = false
      steps.push({ severity: 'WARNING', type: 'CAPSULE_WITNESS_INVALIDATED', actor: 'trust-policy', message: `${id} witness removed (${validWitnesses(s)} valid remain).` })
    }
    steps.push({ severity: 'INFO', type: 'PEER_ISOLATED', actor: 'mesh-gater', message: `All mesh links to ${id} blocked.` })

    let epochEffect = 'None'
    if (s.epoch && s.epoch.state === 'ACTIVE' && s.epoch.signers.includes(id)) {
      s.epoch.state = 'REVOKED'
      epochEffect = `${s.epoch.id} revoked`
      steps.push({ severity: 'CRITICAL', type: 'EPOCH_REVOKED', actor: 'trust-policy', message: `${s.epoch.id} revoked: an authorized signer was quarantined. A fresh quorum is required.` })
    }
    const before = s.capsule
    s.capsule = capsuleFor(s)
    if (before === 'KNOWN_GOOD' && s.capsule !== 'KNOWN_GOOD') {
      steps.push({ severity: 'CRITICAL', type: 'CAPSULE_TRUST_INVALIDATED', actor: 'trust-policy', message: 'Fewer than 3 valid witnesses: Trust Capsule no longer known good.' })
    }
    quorumCheck(s, steps)
    return {
      outcome: 'CONTAINED',
      headline: `${id} quarantined and isolated. Its signatures no longer count.`,
      steps,
      facts: [
        { label: 'Peer status', value: `${id}: QUARANTINED` },
        { label: 'Valid capsule witnesses', value: `${validWitnesses(s)} / 5` },
        { label: 'Trust Capsule', value: s.capsule.replace(/_/g, ' ') },
        { label: 'Epoch effect', value: epochEffect },
      ],
      next: s,
    }
  },
}

const replayAttack: Scenario = {
  id: 'replay-attack',
  name: 'Replay attack',
  description:
    'An attacker resubmits a genuine vote captured from an earlier recovery, hoping it will count toward a new one.',
  expected:
    'The vote is rejected: each signature is bound to one epoch and nonce, so an old signature does not verify for a new request. The tally does not change.',
  components: ['Quorum collector', 'Replay guard'],
  target: null,
  run(state) {
    const s = clone(state)
    const claimed = eligiblePeers(s)[0] ?? 'peer-2'
    const current = s.epoch?.id ?? 'a new recovery request'
    return {
      outcome: 'BLOCKED',
      headline: 'Replayed vote rejected. The tally is unchanged.',
      steps: [
        { severity: 'INFO', type: 'VOTE_RECEIVED', actor: 'quorum', message: `Vote received claiming ${claimed} for ${current}.` },
        { severity: 'WARNING', type: 'VOTE_REPLAY_REJECTED', actor: 'replay-guard', message: 'Nonce already used; signature is bound to PHX-9C02D5E1.' },
        { severity: 'INFO', type: 'TALLY_UNCHANGED', actor: 'quorum', message: `Signatures counted: ${s.epoch?.signers.length ?? 0}.` },
      ],
      facts: [
        { label: 'Claimed signer', value: claimed },
        { label: 'Bound to', value: 'PHX-9C02D5E1 (earlier epoch)' },
        { label: 'State change', value: 'None' },
      ],
      next: s,
    }
  },
}

const networkPartition: Scenario = {
  id: 'network-partition',
  name: 'Network partition',
  description: 'A peer is cut off from the rest of the mesh. It keeps running, but no other peer can reach it.',
  expected:
    'The peer is marked partitioned and excluded from new votes. Its identity stays verified and any signature it already gave stays valid. The coordinator reports whether quorum is still reachable.',
  components: ['Target peer', 'Mesh network', 'Coordinator'],
  target: 'online',
  run(state, target) {
    const id = target as PeerId
    const s = clone(state)
    s.peers[id].connection = 'PARTITIONED'
    const steps: SimStep[] = [
      { severity: 'WARNING', type: 'HEARTBEAT_MISSED', actor: 'mesh', message: `Third consecutive heartbeat missed from ${id}.` },
      { severity: 'WARNING', type: 'PEER_PARTITIONED', actor: 'coordinator', message: `${id} marked PARTITIONED; excluded from new votes.` },
    ]
    if (s.epoch?.state === 'ACTIVE' && s.epoch.signers.includes(id)) {
      steps.push({ severity: 'INFO', type: 'SIGNATURE_RETAINED', actor: 'quorum', message: `${id}'s existing signature on ${s.epoch.id} remains valid.` })
    }
    quorumCheck(s, steps)
    return {
      outcome: 'DEGRADED',
      headline: `${id} partitioned. ${eligiblePeers(s).length} of 5 peers remain eligible.`,
      steps,
      facts: [
        { label: 'Peer status', value: `${id}: PARTITIONED` },
        { label: 'Identity', value: 'Still verified' },
        { label: 'Eligible peers', value: `${eligiblePeers(s).length} / 5` },
      ],
      next: s,
    }
  },
}

const peerFailure: Scenario = {
  id: 'peer-failure',
  name: 'Peer failure',
  description: 'A peer process crashes or its host goes down.',
  expected:
    'The peer is marked offline and cannot vote. Remaining peers continue. If fewer than 3 eligible peers remain, new recoveries cannot be authorized.',
  components: ['Target peer', 'Coordinator'],
  target: 'online',
  run(state, target) {
    const id = target as PeerId
    const s = clone(state)
    s.peers[id].connection = 'OFFLINE'
    const steps: SimStep[] = [
      { severity: 'WARNING', type: 'PEER_UNREACHABLE', actor: 'coordinator', message: `${id} stopped responding (process exited).` },
      { severity: 'WARNING', type: 'PEER_OFFLINE', actor: 'coordinator', message: `${id} marked OFFLINE.` },
    ]
    quorumCheck(s, steps)
    return {
      outcome: 'DEGRADED',
      headline: `${id} offline. ${eligiblePeers(s).length} of 5 peers remain eligible.`,
      steps,
      facts: [
        { label: 'Peer status', value: `${id}: OFFLINE` },
        { label: 'Eligible peers', value: `${eligiblePeers(s).length} / 5` },
      ],
      next: s,
    }
  },
}

const peerRestoration: Scenario = {
  id: 'peer-restoration',
  name: 'Peer restoration',
  description: 'A failed, partitioned or quarantined peer comes back and asks to rejoin.',
  expected:
    'An offline or partitioned peer rejoins only after passing a fresh Ed25519 challenge. A quarantined peer stays quarantined: restoring connectivity never lifts quarantine.',
  components: ['Target peer', 'Coordinator', 'Trust engine'],
  target: 'restorable',
  run(state, target) {
    const id = target as PeerId
    const s = clone(state)
    const p = s.peers[id]
    if (p.identity === 'QUARANTINED') {
      return {
        outcome: 'REJECTED',
        headline: `${id} is reachable again but stays quarantined.`,
        steps: [
          { severity: 'INFO', type: 'RESTORE_REQUESTED', actor: 'operator', message: `Restore requested for ${id}.` },
          { severity: 'INFO', type: 'PEER_REACHABLE', actor: 'mesh', message: `${id} answers on the network.` },
          { severity: 'WARNING', type: 'TRUST_STATUS_PRESERVED', actor: 'trust-engine', message: 'Restoration does not lift quarantine. Only an explicit, audited reset can.' },
        ],
        facts: [
          { label: 'Peer status', value: `${id}: QUARANTINED (unchanged)` },
          { label: 'Can vote', value: 'No' },
        ],
        next: s,
      }
    }
    p.connection = 'ONLINE'
    const steps: SimStep[] = [
      { severity: 'INFO', type: 'PEER_REACHABLE', actor: 'mesh', message: `${id} reachable again.` },
      { severity: 'INFO', type: 'CHALLENGE_ISSUED', actor: 'coordinator', message: `Fresh Ed25519 challenge sent to ${id}.` },
      { severity: 'SUCCESS', type: 'PEER_VERIFIED', actor: 'coordinator', message: `${id} signed the challenge with its registered key.` },
      { severity: 'SUCCESS', type: 'PEER_ELIGIBLE', actor: 'coordinator', message: `${id} eligible to vote.` },
    ]
    quorumCheck(s, steps)
    return {
      outcome: 'RESTORED',
      headline: `${id} verified and back in the quorum pool.`,
      steps,
      facts: [
        { label: 'Peer status', value: `${id}: ONLINE, VERIFIED` },
        { label: 'Eligible peers', value: `${eligiblePeers(s).length} / 5` },
      ],
      next: s,
    }
  },
}

const workloadTamper: Scenario = {
  id: 'workload-tamper',
  name: 'Workload tampering',
  description: 'The payment-api container is modified, so its image digest no longer matches the known-good Trust Capsule.',
  expected:
    'The digest mismatch is detected and recovery credentials are refused for the tampered workload, even if a Recovery Epoch is active.',
  components: ['payment-api', 'Trust Capsule', 'Recovery issuer'],
  target: null,
  run(state) {
    const s = clone(state)
    return {
      outcome: 'BLOCKED',
      headline: 'Tampered workload refused. No credential issued.',
      steps: [
        { severity: 'INFO', type: 'WORKLOAD_REPORTED', actor: 'payment-api', message: 'Reported image digest sha256:9e04…d1a7.' },
        { severity: 'CRITICAL', type: 'DIGEST_MISMATCH', actor: 'trust-policy', message: 'Digest does not match Trust Capsule CAP-PAYAPI-V14.' },
        { severity: 'WARNING', type: 'CREDENTIAL_REJECTED', actor: 'recovery-issuer', message: 'Recovery credential refused for payment-api.' },
      ],
      facts: [
        { label: 'Expected digest', value: 'Matches CAP-PAYAPI-V14' },
        { label: 'Reported digest', value: 'sha256:9e04…d1a7' },
        { label: 'Recovery Epoch', value: epochLabel(s) },
        { label: 'Credentials issued', value: 'None' },
      ],
      next: s,
    }
  },
}

const excessPrivilege: Scenario = {
  id: 'excess-privilege',
  name: 'Excess privilege',
  description: 'During recovery, payment-api asks for ledger:admin in addition to the access it normally needs.',
  expected:
    'The request is refused. Recovery credentials are limited to the scope the quorum authorized (ledger:read, ledger:write), and nothing is issued without an active epoch.',
  components: ['payment-api', 'Recovery issuer', 'Active epoch'],
  target: null,
  run(state) {
    const s = clone(state)
    const active = s.epoch?.state === 'ACTIVE'
    return {
      outcome: 'BLOCKED',
      headline: active ? 'ledger:admin refused: outside the authorized scope.' : 'Refused: there is no active Recovery Epoch.',
      steps: [
        { severity: 'INFO', type: 'CREDENTIAL_REQUESTED', actor: 'payment-api', message: 'Requested ledger:read, ledger:write, ledger:admin.' },
        active
          ? { severity: 'WARNING', type: 'CREDENTIAL_REJECTED', actor: 'recovery-issuer', message: `ledger:admin is outside ${s.epoch?.id} scope (ledger:read, ledger:write).` }
          : { severity: 'WARNING', type: 'CREDENTIAL_REJECTED', actor: 'recovery-issuer', message: 'No active Recovery Epoch; no recovery credential can be issued.' },
      ],
      facts: [
        { label: 'Requested', value: 'ledger:admin' },
        { label: 'Authorized scope', value: active ? 'ledger:read, ledger:write' : 'None (no active epoch)' },
        { label: 'Credentials issued', value: 'None' },
      ],
      next: s,
    }
  },
}

export const scenarios: Scenario[] = [
  iamCompromise,
  roguePeer,
  replayAttack,
  networkPartition,
  peerFailure,
  peerRestoration,
  workloadTamper,
  excessPrivilege,
]
