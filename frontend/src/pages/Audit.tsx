import { Fragment, useMemo, useState } from 'react'
import { ChevronDown, ChevronRight, Download, Search, ShieldCheck } from 'lucide-react'
import { Area, AreaChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { useBackend } from '../api/BackendProvider'
import { coordinator } from '../api/coordinator'
import { errorSummary } from '../api/client'
import type { AuditEvent, AuditVerification } from '../api/types'
import { Badge, Button, Code, Empty, PageHeader, Panel } from '../components/ui'
import { eventSummary, eventTone } from '../lib/events'
import { fmtDateTime, short } from '../lib/format'

const PAGE = 100

/** Events per minute, from the events' own timestamps. */
function perMinute(events: AuditEvent[]) {
  const buckets = new Map<number, number>()
  for (const e of events) {
    const m = Math.floor(new Date(e.timestamp).getTime() / 60000) * 60000
    buckets.set(m, (buckets.get(m) ?? 0) + 1)
  }
  const keys = [...buckets.keys()].sort((a, b) => a - b)
  if (!keys.length) return []
  const out: { t: number; label: string; events: number }[] = []
  for (let t = keys[0]; t <= keys[keys.length - 1]; t += 60000) {
    out.push({ t, label: new Date(t).toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' }), events: buckets.get(t) ?? 0 })
  }
  return out.slice(-120)
}

export function Audit() {
  const { audit, stream } = useBackend()
  const events = useMemo(() => [...(audit?.events ?? [])].sort((a, b) => b.sequence - a.sequence), [audit])
  const [q, setQ] = useState('')
  const [type, setType] = useState('')
  const [open, setOpen] = useState<number | null>(null)
  const [limit, setLimit] = useState(PAGE)
  const [verify, setVerify] = useState<{ status: number; data: AuditVerification } | { error: string } | null>(null)
  const [verifying, setVerifying] = useState(false)

  const types = useMemo(() => [...new Set(events.map((e) => e.event_type))].sort(), [events])
  const filtered = useMemo(() => {
    const needle = q.trim().toLowerCase()
    return events.filter(
      (e) =>
        (!type || e.event_type === type) &&
        (!needle ||
          [e.event_type, e.actor, e.incident_id, e.epoch_id, JSON.stringify(e.payload)].some((v) => v && String(v).toLowerCase().includes(needle))),
    )
  }, [events, q, type])
  const series = useMemo(() => perMinute(events), [events])

  const download = () => {
    if (!audit) return
    // Exactly the coordinator's GET /api/audit response, with the time it was fetched.
    const blob = new Blob([JSON.stringify({ exported_at: new Date().toISOString(), source: coordinator.eventsUrl()?.replace('/api/events', '/api/audit'), ...audit }, null, 2)], {
      type: 'application/json',
    })
    const a = document.createElement('a')
    a.href = URL.createObjectURL(blob)
    a.download = `reclaim-audit-${new Date().toISOString().replace(/[:.]/g, '-')}.json`
    a.click()
    URL.revokeObjectURL(a.href)
  }

  return (
    <div>
      <PageHeader
        eyebrow="Audit"
        title="Audit History"
        description="A verifiable record of recovery events, approvals and state changes. Each event carries the previous event’s hash and an Ed25519 signature by the coordinator’s audit key."
        aside={
          <div className="flex flex-wrap gap-2">
            <Button
              icon={<ShieldCheck className="h-4 w-4" />}
              busy={verifying}
              onClick={async () => {
                setVerifying(true)
                try {
                  setVerify(await coordinator.verifyAudit())
                } catch (err) {
                  setVerify({ error: errorSummary(err) })
                } finally {
                  setVerifying(false)
                }
              }}
            >
              Verify chain
            </Button>
            <Button icon={<Download className="h-4 w-4" />} onClick={download} disabled={!audit}>
              Download log
            </Button>
          </div>
        }
      />

      {verify && (
        <div className="mb-6" role="status">
          {'error' in verify ? (
            <Badge tone="crimson">{verify.error}</Badge>
          ) : (
            <Badge tone={verify.data.valid ? 'ok' : 'crimson'} className="!text-[14px] !px-3 !py-1.5">
              {verify.data.valid ? 'Valid' : 'Invalid'} · {verify.data.message}
              {verify.data.events !== undefined ? ` · ${verify.data.events} events` : ''} · HTTP {verify.status}
            </Badge>
          )}
        </div>
      )}

      <Panel title="Activity" description="Audit events per minute">
        {series.length < 2 ? (
          <p className="text-[14px] text-muted">Not enough history for a timeline yet.</p>
        ) : (
          <div className="h-[140px]">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={series} margin={{ left: 0, right: 8, top: 6, bottom: 0 }}>
                <defs>
                  <linearGradient id="audit-fill" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="#e0444f" stopOpacity={0.35} />
                    <stop offset="100%" stopColor="#e0444f" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <XAxis dataKey="label" tick={{ fill: '#716a6d', fontSize: 12 }} axisLine={false} tickLine={false} minTickGap={40} />
                <YAxis allowDecimals={false} width={32} tick={{ fill: '#716a6d', fontSize: 12 }} axisLine={false} tickLine={false} />
                <Tooltip
                  contentStyle={{ background: '#151316', border: '1px solid rgb(255 255 255 / 0.1)', borderRadius: 10, color: '#f1edea', fontSize: 13 }}
                  labelStyle={{ color: '#a7a0a3' }}
                />
                <Area type="monotone" dataKey="events" name="Events" stroke="#e0444f" strokeWidth={1.5} fill="url(#audit-fill)" />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        )}
      </Panel>

      <Panel
        className="mt-6"
        title="Events"
        description={`${filtered.length} of ${events.length} · live stream ${stream === 'live' ? 'connected' : 'not connected'}`}
        actions={
          <div className="flex flex-wrap gap-2">
            <label className="relative">
              <span className="sr-only">Search events</span>
              <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-faint" />
              <input
                value={q}
                onChange={(e) => setQ(e.target.value)}
                placeholder="Search type, actor, incident…"
                className="h-9 w-64 rounded-lg bg-white/[0.04] pl-9 pr-3 text-[13.5px] text-ink ring-1 ring-inset ring-line-strong placeholder:text-faint focus:outline-none focus:ring-crimson/60"
              />
            </label>
            <select
              aria-label="Filter by event type"
              value={type}
              onChange={(e) => setType(e.target.value)}
              className="h-9 rounded-lg bg-white/[0.04] px-2.5 text-[13.5px] text-ink ring-1 ring-inset ring-line-strong [&>option]:bg-[#151316]"
            >
              <option value="">All event types</option>
              {types.map((t) => (
                <option key={t} value={t}>
                  {t}
                </option>
              ))}
            </select>
          </div>
        }
      >
        {filtered.length === 0 ? (
          <Empty>{events.length ? 'No events match.' : 'The audit chain is empty.'}</Empty>
        ) : (
          <div className="-mx-2 overflow-x-auto">
            <table className="w-full min-w-[820px] text-left text-[14px]">
              <thead className="text-[13px] text-faint">
                <tr>
                  <th className="w-8 px-2 py-2" />
                  <th className="px-2 py-2 font-medium">#</th>
                  <th className="px-2 py-2 font-medium">Timestamp</th>
                  <th className="px-2 py-2 font-medium">Event</th>
                  <th className="px-2 py-2 font-medium">Details</th>
                  <th className="px-2 py-2 font-medium">Actor</th>
                  <th className="px-2 py-2 font-medium">Signature</th>
                </tr>
              </thead>
              <tbody>
                {filtered.slice(0, limit).map((e) => {
                  const expanded = open === e.sequence
                  return (
                    <Fragment key={e.sequence}>
                      <tr
                        tabIndex={0}
                        aria-expanded={expanded}
                        onClick={() => setOpen(expanded ? null : e.sequence)}
                        onKeyDown={(ev) => (ev.key === 'Enter' || ev.key === ' ') && (ev.preventDefault(), setOpen(expanded ? null : e.sequence))}
                        className="cursor-pointer border-t border-line align-top transition-colors hover:bg-white/[0.03]"
                      >
                        <td className="px-2 py-3 text-faint">{expanded ? <ChevronDown className="h-4 w-4" /> : <ChevronRight className="h-4 w-4" />}</td>
                        <td className="px-2 py-3 font-mono text-faint">{e.sequence}</td>
                        <td className="whitespace-nowrap px-2 py-3 text-muted">{fmtDateTime(e.timestamp)}</td>
                        <td className="px-2 py-3">
                          <Badge tone={eventTone(e.event_type)}>{e.event_type}</Badge>
                        </td>
                        <td className="max-w-[320px] px-2 py-3 text-muted">
                          <span className="line-clamp-2">{eventSummary(e.event_type, e.payload) || '—'}</span>
                        </td>
                        <td className="px-2 py-3 font-mono text-[13px] text-muted">{e.actor}</td>
                        <td className="px-2 py-3">
                          <Code title={e.signature}>{short(e.signature, 8, 4)}</Code>
                        </td>
                      </tr>
                      {expanded && (
                        <tr>
                          <td />
                          <td colSpan={6} className="px-2 pb-5">
                            <dl className="grid gap-x-6 gap-y-2 text-[13.5px] sm:grid-cols-[9rem_minmax(0,1fr)]">
                              <dt className="text-faint">Incident / epoch</dt>
                              <dd className="font-mono text-ink">{[e.incident_id, e.epoch_id].filter(Boolean).join(' · ') || '—'}</dd>
                              <dt className="text-faint">Previous hash</dt>
                              <dd className="break-all font-mono text-muted">{e.previous_hash || '—'}</dd>
                              <dt className="text-faint">Current hash</dt>
                              <dd className="break-all font-mono text-muted">{e.current_hash}</dd>
                              <dt className="text-faint">Signature</dt>
                              <dd className="break-all font-mono text-muted">{e.signature}</dd>
                              <dt className="text-faint">Payload</dt>
                              <dd>
                                <pre className="overflow-x-auto whitespace-pre-wrap break-all rounded-lg bg-black/30 p-3 font-mono text-[12.5px] text-muted ring-1 ring-inset ring-line">
                                  {JSON.stringify(e.payload, null, 2)}
                                </pre>
                              </dd>
                            </dl>
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  )
                })}
              </tbody>
            </table>
          </div>
        )}
        {filtered.length > limit && (
          <div className="mt-4 flex justify-center">
            <Button size="sm" variant="ghost" onClick={() => setLimit((l) => l + PAGE)}>
              Show {Math.min(PAGE, filtered.length - limit)} more
            </Button>
          </div>
        )}
      </Panel>
    </div>
  )
}
