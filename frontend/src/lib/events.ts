/*
 * Presentation of audit event types.
 *
 * The backend emits event types only (no severities). The tone and category
 * below are this UI's own classification of those types, used for colour
 * and grouping, and they are labelled as such wherever they are shown.
 * Event types not listed here are shown with a neutral tone.
 */

export type Tone = 'crimson' | 'warn' | 'ok' | 'violet' | 'neutral'

/** Events that record an attack, a fault or a rejected security check. */
const DETECTIONS: Record<string, { tone: Tone; label: string }> = {
  IAM_COMPROMISED: { tone: 'crimson', label: 'IAM compromise' },
  WORKLOAD_TAMPERED: { tone: 'crimson', label: 'Workload tampered' },
  ATTESTATION_FAILED: { tone: 'crimson', label: 'Attestation failed' },
  PEER_QUARANTINED: { tone: 'crimson', label: 'Peer quarantined' },
  EPOCH_REVOKED: { tone: 'crimson', label: 'Epoch revoked' },
  CAPSULE_TRUST_INVALIDATED: { tone: 'crimson', label: 'Capsule trust invalidated' },
  PRIVILEGE_ESCALATION_BLOCKED: { tone: 'warn', label: 'Privilege escalation blocked' },
  ROGUE_ADMISSION_BLOCKED: { tone: 'warn', label: 'Rogue peer blocked' },
  REPLAY_ATTEMPT_REJECTED: { tone: 'warn', label: 'Replay rejected' },
  UNKNOWN_PEER_REJECTED: { tone: 'warn', label: 'Unknown peer rejected' },
  P2P_MESSAGE_REJECTED: { tone: 'warn', label: 'Peer message rejected' },
  RECOVERY_VOTE_REJECTED: { tone: 'warn', label: 'Vote rejected' },
  CREDENTIAL_REJECTED: { tone: 'warn', label: 'Credential rejected' },
  CAPSULE_WITNESS_INVALIDATED: { tone: 'warn', label: 'Witness invalidated' },
  EPOCH_TRANSITION_FAILED: { tone: 'warn', label: 'Epoch transition failed' },
  EPOCH_ACTIVATION_FAILED: { tone: 'warn', label: 'Epoch activation failed' },
  PEER_OFFLINE: { tone: 'warn', label: 'Peer partitioned' },
  LAB_FAULT_STARTED: { tone: 'warn', label: 'Lab fault injected' },
}

const OTHER: Record<string, Tone> = {
  EPOCH_AUTHORIZED: 'ok',
  RECOVERY_VOTE_ACCEPTED: 'ok',
  EMERGENCY_CREDENTIAL_ISSUED: 'ok',
  CAPSULE_TRUSTED: 'ok',
  CAPSULE_REWITNESSED: 'ok',
  CAPSULE_WITNESSED: 'ok',
  PEER_RESTORED: 'ok',
  INCIDENT_DECLARED: 'violet',
  EPOCH_BURNED: 'violet',
  DEMO_RESET: 'neutral',
  PEER_QUARANTINE_CLEARED: 'neutral',
}

export function isDetection(type: string): boolean {
  return type in DETECTIONS
}

export function eventTone(type: string): Tone {
  return DETECTIONS[type]?.tone ?? OTHER[type] ?? 'neutral'
}

export function detectionLabel(type: string): string {
  return DETECTIONS[type]?.label ?? type
}

/** One-line description of an event from its own payload fields. */
export function eventSummary(type: string, payload: Record<string, unknown> | null): string {
  const p = payload ?? {}
  const str = (k: string) => (p[k] === undefined || p[k] === null ? '' : String(p[k]))
  switch (type) {
    case 'RECOVERY_VOTE_ACCEPTED':
      return `Vote ${str('votes')} of ${str('threshold')} accepted`
    case 'EPOCH_AUTHORIZED':
      return `Quorum reached with ${str('votes')} signatures`
    case 'INCIDENT_DECLARED':
      return `Authorization hash ${String(p.authorization_hash ?? '').slice(0, 12)}…`
    case 'PEER_TRUST_CHANGED':
      return `${str('from') || '—'} → ${str('to')}: ${str('reason')}`
    case 'SIGNER_SET_CHANGED':
      return `Selected signers: ${Array.isArray(p.selected) ? (p.selected as string[]).join(', ') || 'none' : '—'}`
    case 'EMERGENCY_CREDENTIAL_ISSUED':
      return `Audience ${str('audience')}, permissions ${Array.isArray(p.permissions) ? (p.permissions as string[]).join(', ') : '—'}`
    case 'ATTESTATION_FAILED':
      return `Expected ${str('expected_image')}, got ${str('actual_image')}`
    case 'EPOCH_BURNED':
      return `Issuer key ${str('issuer_private_key')}; status ${str('status')}`
    case 'AUTOMATION_CHANGED':
      return `Automatic recovery ${p.enabled ? 'enabled' : 'disabled'}`
    default: {
      const reason = str('reason') || str('validator_result') || str('fault') || str('decision')
      if (reason) return reason
      const keys = Object.keys(p)
      return keys.length ? keys.map((k) => `${k}: ${typeof p[k] === 'object' ? JSON.stringify(p[k]) : String(p[k])}`).join(' · ') : ''
    }
  }
}
