import { useEffect, useState } from 'react'
import { Box, CheckCircle2, ShieldCheck, XCircle } from 'lucide-react'
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { useBackend, useCoordinatorState } from '../api/BackendProvider'
import { coordinator } from '../api/coordinator'
import { errorSummary } from '../api/client'
import type { AuditVerification, Metrics } from '../api/types'
import { LayerStack } from '../components/LayerStack'
import { Badge, Button, Code, Empty, KeyValue, PageHeader, Panel, statusTone } from '../components/ui'
import { fmtAgo, fmtDateTime, humanize, list, short } from '../lib/format'

const COUNTERS: [string, string][] = [
  ['phoenix_credentials_issued', 'Credentials issued'],
  ['phoenix_credentials_rejected', 'Credentials rejected'],
  ['phoenix_attestation_failures', 'Attestation failures'],
  ['phoenix_replay_attempts', 'Replays rejected'],
  ['phoenix_peers_quarantined', 'Peers quarantined'],
]

function useMetrics() {
  const { state } = useBackend()
  const [metrics, setMetrics] = useState<Metrics | null>(null)
  const [error, setError] = useState<string | null>(null)
  const key = state?.events.at(-1)?.sequence
  useEffect(() => {
    const ctrl = new AbortController()
    coordinator
      .metrics(ctrl.signal)
      .then((m) => {
        setMetrics(m)
        setError(null)
      })
      .catch((err) => !ctrl.signal.aborted && setError(errorSummary(err)))
    return () => ctrl.abort()
  }, [key])
  return { metrics, error }
}

export function Security() {
  const s = useCoordinatorState()
  const { audit } = useBackend()
  const capsule = s.capsules[0]
  const { metrics, error: metricsError } = useMetrics()
  const [verify, setVerify] = useState<{ status: number; data: AuditVerification; at: number } | { error: string } | null>(null)
  const [verifying, setVerifying] = useState(false)

  const runVerify = async () => {
    setVerifying(true)
    try {
      const r = await coordinator.verifyAudit()
      setVerify({ ...r, at: Date.now() })
    } catch (err) {
      setVerify({ error: errorSummary(err) })
    } finally {
      setVerifying(false)
    }
  }

  const chart = metrics ? COUNTERS.map(([k, label]) => ({ label, value: metrics[k] ?? 0, present: k in metrics })) : []
  const witnesses = capsule?.witness_signatures ?? []

  return (
    <div>
      <PageHeader
        eyebrow="Security"
        title="Trust & Verification"
        description="The cryptographic evidence the coordinator relies on: the signed audit chain, the witnessed trust capsule and a fresh identity challenge for every peer."
        aside={<Badge tone={statusTone(s.security_level)} className="!text-[14px] !px-3 !py-1.5">{s.security_level === 'SAFE_MODE' ? 'Safe mode — privileged issuance blocked' : 'Secure'}</Badge>}
      />

      <div className="grid gap-6 lg:grid-cols-[minmax(0,0.95fr)_minmax(0,1.05fr)]">
        <Panel
          title="Audit chain integrity"
          description="Hash-linked, Ed25519-signed events. Verification runs on the coordinator (POST /api/audit/verify)."
          actions={
            <Button size="sm" variant="primary" icon={<ShieldCheck className="h-4 w-4" />} busy={verifying} onClick={() => void runVerify()}>
              Verify chain
            </Button>
          }
        >
          {!verify ? (
            <p className="text-[14px] text-muted">Not verified in this session.</p>
          ) : 'error' in verify ? (
            <p className="text-[14px] text-crimson-soft">{verify.error}</p>
          ) : (
            <div className={`flex items-start gap-3 rounded-xl px-4 py-3 ring-1 ring-inset ${verify.data.valid ? 'bg-ok/[0.07] ring-ok/20' : 'bg-crimson/[0.08] ring-crimson/25'}`}>
              {verify.data.valid ? <CheckCircle2 className="mt-0.5 h-5 w-5 text-ok" /> : <XCircle className="mt-0.5 h-5 w-5 text-crimson-soft" />}
              <div>
                <p className="font-medium text-ink">{verify.data.valid ? 'Chain valid' : 'Chain failed verification'}</p>
                <p className="text-[14px] text-muted">
                  {verify.data.message}
                  {verify.data.events !== undefined ? ` · ${verify.data.events} events` : ''} · HTTP {verify.status} · {new Date(verify.at).toLocaleTimeString()}
                </p>
              </div>
            </div>
          )}
          <KeyValue
            className="mt-4"
            rows={[
              ['Events', String(audit?.events.length ?? '—')],
              ['Audit public key', <Code title={audit?.public_key}>{short(audit?.public_key, 16, 6)}</Code>],
              ['Head hash', <Code title={audit?.events.at(-1)?.current_hash}>{short(audit?.events.at(-1)?.current_hash, 16, 6)}</Code>],
            ]}
          />
        </Panel>

        <Panel title="Security counters" description="GET /metrics (Prometheus)">
          {metricsError ? (
            <p className="text-[14px] text-crimson-soft">{metricsError}</p>
          ) : !metrics ? (
            <p className="text-[14px] text-muted">Loading…</p>
          ) : (
            <div className="h-[220px]">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={chart} layout="vertical" margin={{ left: 8, right: 16, top: 4, bottom: 4 }}>
                  <CartesianGrid horizontal={false} stroke="rgb(255 255 255 / 0.06)" />
                  <XAxis type="number" allowDecimals={false} tick={{ fill: '#716a6d', fontSize: 12 }} axisLine={false} tickLine={false} />
                  <YAxis type="category" dataKey="label" width={150} tick={{ fill: '#a7a0a3', fontSize: 13 }} axisLine={false} tickLine={false} />
                  <Tooltip
                    cursor={{ fill: 'rgb(255 255 255 / 0.04)' }}
                    contentStyle={{ background: '#151316', border: '1px solid rgb(255 255 255 / 0.1)', borderRadius: 10, color: '#f1edea', fontSize: 13 }}
                    labelStyle={{ color: '#a7a0a3' }}
                  />
                  <Bar dataKey="value" name="Count" fill="#e0444f" radius={[0, 6, 6, 0]} barSize={14} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </Panel>
      </div>

      <Panel className="mt-6" title="Trust capsule" description="A known-good reference of the workload’s identity, used to anchor every recovery">
        {capsule ? (
          <div className="grid items-center gap-8 md:grid-cols-[240px_minmax(0,1fr)_minmax(0,1fr)]">
            <div className="flex justify-center">
              <LayerStack icon={<Box className="h-8 w-8" strokeWidth={1.5} />} state={capsule.status === 'KNOWN_GOOD' ? 'active' : 'alert'} size={220} label={`Capsule ${capsule.capsule_id} is ${capsule.status}`} />
            </div>
            <KeyValue
              rows={[
                ['Capsule', <Code>{capsule.capsule_id}</Code>],
                ['Version', `v${capsule.version}`],
                ['Created', fmtDateTime(capsule.created_at)],
                ['Hash (SHA-256)', <Code title={capsule.hash}>{short(capsule.hash, 10, 6)}</Code>],
                ['Status', <Badge tone={statusTone(capsule.status)}>{capsule.status === 'KNOWN_GOOD' ? 'Verified · known good' : humanize(capsule.status)}</Badge>],
                ['Workload', `${capsule.workload_id} · ${capsule.container_image}`],
              ]}
            />
            <KeyValue
              rows={[
                ['Image digest', <Code>{capsule.image_digest}</Code>],
                ['Config hash', <Code>{capsule.config_hash}</Code>],
                ['Allowed actions', list(capsule.allowed_actions)],
                ['Allowed resources', list(capsule.allowed_resources)],
                ['Max emergency TTL', `${capsule.maximum_emergency_ttl_seconds} s`],
                ['Witnesses', `${witnesses.length} trusted (threshold ${s.quorum.threshold})`],
              ]}
            />
          </div>
        ) : (
          <Empty>The coordinator reported no capsule.</Empty>
        )}
        {witnesses.length > 0 && (
          <div className="-mx-2 mt-6 overflow-x-auto border-t border-line pt-4">
            <table className="w-full min-w-[560px] text-left text-[14px]">
              <thead className="text-[13px] text-faint">
                <tr>
                  <th className="px-2 py-2 font-medium">Witness</th>
                  <th className="px-2 py-2 font-medium">Witnessed</th>
                  <th className="px-2 py-2 font-medium">Signature (capsule-witness domain)</th>
                </tr>
              </thead>
              <tbody>
                {witnesses.map((w) => (
                  <tr key={w.peer_id} className="border-t border-line">
                    <td className="px-2 py-2.5 font-mono text-ink">{w.peer_id}</td>
                    <td className="px-2 py-2.5 text-muted">{fmtDateTime(w.witnessed_at)}</td>
                    <td className="px-2 py-2.5">
                      <Code title={w.signature}>{short(w.signature, 24, 8)}</Code>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>

      <Panel className="mt-6" title="Identity challenges" description="The coordinator challenges every peer every 2 s with a fresh nonce; the peer must answer with its registered Ed25519 key">
        <div className="-mx-2 overflow-x-auto">
          <table className="w-full min-w-[760px] text-left text-[14px]">
            <thead className="text-[13px] text-faint">
              <tr>
                <th className="px-2 py-2 font-medium">Peer</th>
                <th className="px-2 py-2 font-medium">Verdict</th>
                <th className="px-2 py-2 font-medium">Reason</th>
                <th className="px-2 py-2 font-medium">Latency</th>
                <th className="px-2 py-2 font-medium">Checked</th>
                <th className="px-2 py-2 font-medium">Proof hash</th>
              </tr>
            </thead>
            <tbody>
              {s.peers.map((p) => {
                const e = s.trust_evidence[p.id]
                return (
                  <tr key={p.id} className="border-t border-line align-top">
                    <td className="px-2 py-3 font-mono text-ink">{p.id}</td>
                    <td className="px-2 py-3">{e ? <Badge tone={statusTone(e.verdict)}>{e.verdict}</Badge> : <span className="text-faint">No result</span>}</td>
                    <td className="max-w-[360px] px-2 py-3 text-muted">{e?.reason ?? '—'}</td>
                    <td className="px-2 py-3 text-muted">{e ? `${e.latency_ms} ms` : '—'}</td>
                    <td className="px-2 py-3 text-muted">{e ? fmtAgo(e.checked_at) : '—'}</td>
                    <td className="px-2 py-3">{e?.proof_hash ? <Code title={e.proof_hash}>{short(e.proof_hash, 10, 4)}</Code> : <span className="text-faint">—</span>}</td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      </Panel>

      <div className="mt-6 grid gap-6 lg:grid-cols-2">
        <Panel title="AI analyst" description="Optional local model (Ollama) that explains peer evidence; it has no authority over recovery">
          <KeyValue
            rows={[
              ['Status', <Badge tone={s.analyst.status === 'READY' ? 'ok' : s.analyst.status === 'DISABLED' ? 'neutral' : 'warn'}>{humanize(s.analyst.status)}</Badge>],
              ['Model', s.analyst.model || '—'],
              ...(s.analyst.error ? ([['Error', s.analyst.error]] as [string, string][]) : []),
            ]}
          />
          {(s.analyst.assessments ?? []).length > 0 ? (
            <ul className="mt-4 space-y-3">
              {(s.analyst.assessments ?? []).map((a) => (
                <li key={a.peer_id} className="text-[14px]">
                  <span className="font-mono text-ink">{a.peer_id}</span> <Badge>{a.classification}</Badge>
                  <p className="mt-1 text-muted">{a.explanation}</p>
                </li>
              ))}
            </ul>
          ) : (
            <p className="mt-3 text-[13.5px] text-faint">
              {s.analyst.status === 'DISABLED' ? 'The coordinator was started without OLLAMA_URL, so the analyst is off.' : 'No assessment has been published yet.'}
            </p>
          )}
        </Panel>
        <Panel title="Access to this console’s API" description="What the backend enforces today">
          <ul className="space-y-3 text-[14px] text-muted">
            <li>
              <span className="text-ink">No authentication on /api routes.</span> The coordinator accepts every request from any origin (CORS *). Run it on a trusted
              network only.
            </li>
            <li>
              <span className="text-ink">mTLS mode is not browser-reachable.</span> With PHOENIX_TLS_MODE=mtls every service, the coordinator included, requires a client
              certificate from the service CA, so this console works with PHOENIX_TLS_MODE=off only.
            </li>
            <li>
              <span className="text-ink">Demo mode only.</span> The backend refuses PHOENIX_DEMO=false: threshold issuer signing, hardware attestation and durable state
              are not implemented.
            </li>
          </ul>
        </Panel>
      </div>
    </div>
  )
}
