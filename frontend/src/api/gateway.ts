/* Every backend call the console makes (ARCHITECTURE_V2 §22.2). */
import { request } from './client'
import type { AuditPage, AuditResult, CapsuleView, CheckpointsView, IncidentView, IssuersView, LabResult, PaymentResult, PeersView, Prepared, RevStatus, Session, StateView } from './types'

export const api = {
  session: () => request<Session>('/auth/session'),
  login: (username: string, password: string) => request<Session>('/auth/login', { method: 'POST', body: { username, password } }),
  logout: () => request<unknown>('/auth/logout', { method: 'POST' }),

  state: () => request<StateView>('/api/v2/state'),
  peers: () => request<PeersView>('/api/v2/peers'),
  incidents: () => request<{ server_time: string; incidents: IncidentView[] }>('/api/v2/incidents'),
  incident: (id: string) => request<IncidentView>(`/api/v2/incidents/${encodeURIComponent(id)}`),
  capsule: () => request<CapsuleView>('/api/v2/capsule'),
  revocations: () => request<{ server_time: string; revocations: RevStatus[] }>('/api/v2/revocations'),
  revocation: (h: string) => request<RevStatus>(`/api/v2/revocations/${encodeURIComponent(h)}`),
  issuers: () => request<IssuersView>('/api/v2/issuers'),
  audit: (offset = 0, limit = 50) => request<AuditPage>(`/api/v2/audit?offset=${offset}&limit=${limit}`),
  checkpoints: () => request<CheckpointsView>('/api/v2/audit/checkpoints'),
  exportAudit: () => request<unknown>('/api/v2/audit/export', { timeoutMs: 30000 }),
  verifyAudit: () => request<AuditResult>('/api/v2/audit/verify', { method: 'POST', body: {}, timeoutMs: 30000 }),

  prepare: (action: string, parameters: Record<string, unknown>) => request<Prepared>('/api/v2/sign-requests', { method: 'POST', body: { action, parameters } }),
  submit: <T,>(path: string, requestHash: string, signatureBlock: string) =>
    request<T>(path, { method: 'POST', body: { signing_request_hash: requestHash, signature_block: signatureBlock }, timeoutMs: 20000 }),

  paymentTest: (amountCents: number) => request<PaymentResult>('/api/v2/payment-test', { method: 'POST', body: { amount_cents: amountCents }, timeoutMs: 30000 }),
  lab: (scenario: string) => request<LabResult>(`/api/v2/lab/${encodeURIComponent(scenario)}`, { method: 'POST', body: {}, timeoutMs: 60000 }),
}
