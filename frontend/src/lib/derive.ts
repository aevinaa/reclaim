/*
 * Views derived from the signed audit chain (GET /api/audit).
 *
 * The backend has no incident store: an incident is the INCIDENT_DECLARED
 * event that opens a recovery epoch, plus every later event tagged with the
 * same incident_id. Everything here is computed from those events and from
 * the current epoch in /api/state; nothing is estimated.
 *
 * The chain is held in memory by the coordinator, so these figures cover the
 * time since the coordinator process started.
 */
import type { AuditEvent, RecoveryEpoch } from '../api/types'
import { isDetection } from './events'

export interface IncidentRecord {
  incidentId: string
  epochId: string
  declaredAt: string
  initiator: string
  votesAccepted: number
  votesRejected: number
  authorizedAt: string | null
  /** ms from declaration to EPOCH_AUTHORIZED, when it happened. */
  timeToQuorumMs: number | null
  credentialsIssued: number
  /** Live epoch status for the current incident; otherwise the last recorded outcome. */
  status: string
  /** True when this incident's epoch is the coordinator's current epoch. */
  current: boolean
  events: AuditEvent[]
}

export function deriveIncidents(events: AuditEvent[], currentEpoch: RecoveryEpoch | null): IncidentRecord[] {
  const sorted = [...events].sort((a, b) => a.sequence - b.sequence)
  const declared = sorted.filter((e) => e.event_type === 'INCIDENT_DECLARED' && e.incident_id)
  return declared
    .map((d) => {
      const own = sorted.filter((e) => e.incident_id === d.incident_id)
      const nextBoundary = sorted.find(
        (e) => e.sequence > d.sequence && (e.event_type === 'DEMO_RESET' || (e.event_type === 'INCIDENT_DECLARED' && e !== d)),
      )
      const authorized = own.find((e) => e.event_type === 'EPOCH_AUTHORIZED') ?? null
      const current = currentEpoch?.incident_id === d.incident_id
      let status: string
      if (current && currentEpoch) {
        status = currentEpoch.revocation_state === 'BURNED' ? `${currentEpoch.status} · BURNED` : currentEpoch.status
      } else if (own.some((e) => e.event_type === 'EPOCH_BURNED')) status = 'BURNED'
      else if (own.some((e) => e.event_type === 'EPOCH_REVOKED')) status = 'REVOKED'
      else if (nextBoundary?.event_type === 'DEMO_RESET') status = 'CLOSED BY RESET'
      else if (nextBoundary) status = 'SUPERSEDED'
      else status = 'ENDED'
      return {
        incidentId: d.incident_id as string,
        epochId: d.epoch_id ?? '',
        declaredAt: d.timestamp,
        initiator: d.actor,
        votesAccepted: own.filter((e) => e.event_type === 'RECOVERY_VOTE_ACCEPTED').length,
        votesRejected: own.filter((e) => e.event_type === 'RECOVERY_VOTE_REJECTED').length,
        authorizedAt: authorized?.timestamp ?? null,
        timeToQuorumMs: authorized ? new Date(authorized.timestamp).getTime() - new Date(d.timestamp).getTime() : null,
        credentialsIssued: own.filter((e) => e.event_type === 'EMERGENCY_CREDENTIAL_ISSUED').length,
        status,
        current,
        events: own,
      }
    })
    .reverse()
}

export interface ChainStats {
  declared: number
  authorized: number
  /** authorized / declared, or null when nothing was declared. */
  quorumRate: number | null
  meanTimeToQuorumMs: number | null
  credentialsIssued: number
  detections: number
  events: number
  since: string | null
}

export function chainStats(events: AuditEvent[], incidents: IncidentRecord[]): ChainStats {
  const times = incidents.map((i) => i.timeToQuorumMs).filter((v): v is number => v !== null)
  const authorized = incidents.filter((i) => i.authorizedAt).length
  return {
    declared: incidents.length,
    authorized,
    quorumRate: incidents.length ? authorized / incidents.length : null,
    meanTimeToQuorumMs: times.length ? times.reduce((a, b) => a + b, 0) / times.length : null,
    credentialsIssued: events.filter((e) => e.event_type === 'EMERGENCY_CREDENTIAL_ISSUED').length,
    detections: events.filter((e) => isDetection(e.event_type)).length,
    events: events.length,
    since: events.length ? [...events].sort((a, b) => a.sequence - b.sequence)[0].timestamp : null,
  }
}

export function detections(events: AuditEvent[]): AuditEvent[] {
  return events.filter((e) => isDetection(e.event_type)).sort((a, b) => b.sequence - a.sequence)
}
