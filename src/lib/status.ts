import type {
  AttemptOutcome,
  CapsuleStatus,
  ChallengeResult,
  EpochState,
  EventSeverity,
  IamState,
  IncidentSeverity,
  IncidentStatus,
  PeerConnection,
  PeerIdentity,
  SystemState,
  Tone,
  VoteStatus,
  WitnessState,
} from '../types'

// Single place that maps every domain state to a visual tone. Red ("crit") is
// reserved for genuinely critical states; amber ("warn") for degradation.

export const connectionTone: Record<PeerConnection, Tone> = {
  ONLINE: 'ok',
  DEGRADED: 'warn',
  PARTITIONED: 'warn',
  OFFLINE: 'warn',
  ISOLATED: 'crit',
}

export const identityTone: Record<PeerIdentity, Tone> = {
  VERIFIED: 'ok',
  SUSPECT: 'warn',
  QUARANTINED: 'crit',
  UNVERIFIED: 'neutral',
}

export const voteTone: Record<VoteStatus, Tone> = {
  APPROVED: 'ok',
  PENDING: 'info',
  NO_RESPONSE: 'warn',
  NOT_ELIGIBLE: 'neutral',
}

export const challengeTone: Record<ChallengeResult, Tone> = {
  PASS: 'ok',
  FAIL: 'crit',
  TIMEOUT: 'warn',
}

export const witnessTone: Record<WitnessState, Tone> = {
  VALID: 'ok',
  INVALIDATED: 'crit',
  NONE: 'neutral',
}

export const severityTone: Record<IncidentSeverity, Tone> = {
  CRITICAL: 'crit',
  HIGH: 'warn',
  MEDIUM: 'info',
  LOW: 'neutral',
}

export const incidentStatusTone: Record<IncidentStatus, Tone> = {
  OPEN: 'warn',
  INVESTIGATING: 'warn',
  CONTAINED: 'info',
  RESOLVED: 'ok',
}

export const eventTone: Record<EventSeverity, Tone> = {
  INFO: 'neutral',
  SUCCESS: 'ok',
  WARNING: 'warn',
  CRITICAL: 'crit',
}

export const epochTone: Record<EpochState, Tone> = {
  PENDING: 'info',
  ACTIVE: 'ok',
  BURNED: 'neutral',
  EXPIRED: 'neutral',
  REVOKED: 'crit',
}

export const attemptTone: Record<AttemptOutcome, Tone> = {
  COMPLETED: 'ok',
  EXPIRED: 'warn',
  REVOKED: 'crit',
  IN_PROGRESS: 'info',
}

export const capsuleTone: Record<CapsuleStatus, Tone> = {
  KNOWN_GOOD: 'ok',
  WITNESS_QUORUM_LOST: 'crit',
  UNWITNESSED: 'warn',
}

export const systemTone: Record<SystemState, Tone> = {
  OPERATIONAL: 'ok',
  DEGRADED: 'warn',
  CRITICAL: 'crit',
}

export const iamTone: Record<IamState, Tone> = {
  HEALTHY: 'ok',
  COMPROMISED: 'crit',
  UNREACHABLE: 'warn',
}

/** Tailwind classes per tone. Kept as literal strings so Tailwind can see them. */
export const toneText: Record<Tone, string> = {
  ok: 'text-accent',
  warn: 'text-warn',
  crit: 'text-crit',
  info: 'text-info',
  neutral: 'text-muted',
}

export const toneDot: Record<Tone, string> = {
  ok: 'bg-accent',
  warn: 'bg-warn',
  crit: 'bg-crit',
  info: 'bg-info',
  neutral: 'bg-faint',
}

export const toneBadge: Record<Tone, string> = {
  ok: 'bg-accent/10 text-accent ring-accent/25',
  warn: 'bg-warn/10 text-warn ring-warn/25',
  crit: 'bg-crit/10 text-crit ring-crit/30',
  info: 'bg-info/10 text-info ring-info/25',
  neutral: 'bg-white/[0.04] text-muted ring-white/10',
}

/** Raw hex per tone for SVG and chart fills. */
export const toneHex: Record<Tone, string> = {
  ok: '#35b9a4',
  warn: '#d6a13f',
  crit: '#df625a',
  info: '#80a6c1',
  neutral: '#62737f',
}
