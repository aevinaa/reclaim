/*
 * PhoenixMesh coordinator API. One function per route registered in
 * phoenix/coordinator/server.go (State.Handler). Paths, methods and bodies
 * are exactly the backend's; none of these routes take a request body.
 */
import { config } from './config'
import { request, requestText } from './client'
import type {
  ActionResult,
  AuditLog,
  AuditVerification,
  AutonomyResult,
  CoordinatorAction,
  CoordinatorState,
  EpochAuthorizationResponse,
  LabResult,
  Metrics,
  RecoveryEpoch,
  VoteResult,
} from './types'

const base = () => config.coordinatorUrl

export const coordinator = {
  /** GET /healthz */
  health: (signal?: AbortSignal) => request<{ status: string }>(base(), '/healthz', { signal, timeoutMs: 4000 }),

  /** GET /api/state — peers, epoch, capsule, mesh evidence, trust evidence, automation, analyst. */
  state: (signal?: AbortSignal) => request<CoordinatorState>(base(), '/api/state', { signal }),

  /** GET /api/audit — the full signed audit chain and the audit public key. */
  audit: (signal?: AbortSignal) => request<AuditLog>(base(), '/api/audit', { signal }),

  /** POST /api/audit/verify — 200 valid, 409 invalid (both carry a JSON verdict). */
  verifyAudit: () => request<AuditVerification>(base(), '/api/audit/verify', { method: 'POST', acceptStatus: [409] }),

  /** GET /metrics — Prometheus text exposition. */
  metrics: async (signal?: AbortSignal): Promise<Metrics> => parseMetrics(await requestText(base(), '/metrics', { signal })),

  /** GET /api/epoch/authorization — 404 (no epoch) is returned as null. */
  epochAuthorization: async (signal?: AbortSignal): Promise<EpochAuthorizationResponse | null> => {
    const r = await request<EpochAuthorizationResponse | { ok: false; error: string }>(base(), '/api/epoch/authorization', {
      signal,
      acceptStatus: [404],
    })
    return r.status === 404 ? null : (r.data as EpochAuthorizationResponse)
  },

  /** POST /api/recovery/declare — opens a new epoch for voting (201). */
  declare: () => request<RecoveryEpoch>(base(), '/api/recovery/declare', { method: 'POST' }),

  /** POST /api/recovery/vote/{peerID} — asks that peer to sign the current authorization. */
  vote: (peerId: string) => request<VoteResult>(base(), `/api/recovery/vote/${encodeURIComponent(peerId)}`, { method: 'POST', timeoutMs: 10000 }),

  /** POST /api/actions/{action} */
  action: (action: CoordinatorAction) =>
    request<ActionResult>(base(), `/api/actions/${action}`, { method: 'POST', timeoutMs: 15000 }),

  /** POST /api/autonomy/toggle — flips automatic recovery and returns the new value. */
  toggleAutonomy: () => request<AutonomyResult>(base(), '/api/autonomy/toggle', { method: 'POST' }),

  /** POST /api/lab/equivocate/{peerID} — needs PHOENIX_LAB=true on that peer. */
  equivocate: (peerId: string) =>
    request<LabResult>(base(), `/api/lab/equivocate/${encodeURIComponent(peerId)}`, { method: 'POST' }),

  /** URL of the server-sent event stream (GET /api/events, event name "security"). */
  eventsUrl: () => (base() ? `${base()}/api/events` : null),
}

/** Parses "name value" lines; comments and labelled series are ignored. */
export function parseMetrics(text: string): Metrics {
  const out: Metrics = {}
  for (const line of text.split('\n')) {
    const t = line.trim()
    if (!t || t.startsWith('#')) continue
    const m = /^([a-zA-Z_:][a-zA-Z0-9_:]*)\s+(-?[0-9.eE+-]+|NaN|\+Inf|-Inf)$/.exec(t)
    if (m) out[m[1]] = Number(m[2])
  }
  return out
}
