/* Presentation of v2 audit event types (UI-only: derived from the event itself). */

export type Tone = 'crimson' | 'warn' | 'ok' | 'violet' | 'neutral'

const tones: Record<string, Tone> = {
  INCIDENT_DECLARED: 'warn',
  RECOVERY_APPROVED: 'violet',
  VOTE_RECORDED: 'violet',
  VOTE_REJECTED: 'crimson',
  CAPSULE_WITNESSED: 'ok',
  CREDENTIAL_ISSUED: 'ok',
  CREDENTIAL_DENIED: 'crimson',
  EPOCH_REVOKED: 'crimson',
  ISSUER_COMPROMISE_DECLARED: 'crimson',
  LEDGER_RECEIPT: 'ok',
  PEER_QUARANTINED: 'crimson',
  GATEWAY_ASSERTION_REJECTED: 'crimson',
  GATEWAY_ASSERTION_ANOMALY: 'crimson',
  SIGNED_ACTION_REFUSED: 'warn',
  REJECTIONS_SUMMARY: 'warn',
  AUDIT_VERIFIED: 'ok',
  STATE_TAIL_TRUNCATED: 'warn',
  COORDINATOR_STARTED: 'neutral',
}

export function eventTone(type: string): Tone {
  if (type.startsWith('LAB_')) return 'violet'
  if (type === 'EPOCH_TRANSITION') return 'neutral'
  return tones[type] ?? 'neutral'
}

const str = (v: unknown) => (typeof v === 'string' ? v : v === undefined || v === null ? '' : JSON.stringify(v))

/** One line built only from the event's own payload. */
export function eventSummary(type: string, p: Record<string, unknown> | null): string {
  const x = p ?? {}
  switch (type) {
    case 'EPOCH_TRANSITION':
      return `${str(x.incident_id)} ${str(x.from)} → ${str(x.to)}${x.reason ? ` · ${str(x.reason)}` : ''}`
    case 'INCIDENT_DECLARED':
      return `${str(x.incident_id)} ${str(x.type)}${x.requests_recovery ? ' · recovery requested' : ''}`
    case 'RECOVERY_APPROVED':
      return `${str(x.incident_id)} approved · epoch ${str(x.epoch_id)}`
    case 'VOTE_RECORDED':
      return `vote for ${str(x.epoch_id)}`
    case 'CREDENTIAL_ISSUED':
      return `${str(x.epoch_id)} · ${str(x.permissions)} · TTL ${str(x.ttl_seconds)} s`
    case 'CREDENTIAL_DENIED':
      return str(x.reason)
    case 'EPOCH_REVOKED':
      return `${str(x.epoch_id)} revoked (${str(x.source)})`
    case 'ISSUER_COMPROMISE_DECLARED':
      return `kid ${str(x.kid)} · ${str(x.reason)}`
    case 'LEDGER_RECEIPT':
      return `${str(x.kind)} · trust_seq ${str(x.trust_seq)} · fence txn ${str(x.fence_txn_seq)}`
    case 'PEER_QUARANTINED':
      return `${str(x.peer)} · ${str(x.reason)}`
    case 'AUDIT_VERIFIED':
      return `${str(x.status)} · anchored to seq ${str(x.anchored_seq)}`
    case 'GATEWAY_ASSERTION_REJECTED':
    case 'SIGNED_ACTION_REFUSED':
      return str(x.reason)
    case 'GATEWAY_ASSERTION_ANOMALY':
      return `ignored fields ${str(x.ignored_fields)} for ${str(x.operator_id)}`
  }
  const keys = Object.keys(x).filter((k) => k !== 'simulated')
  return keys.slice(0, 3).map((k) => `${k}: ${str(x[k])}`).join(' · ')
}
