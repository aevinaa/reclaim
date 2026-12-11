import { Link } from 'react-router-dom'
import { useLive } from '../api/Live'
import { AsOf, Simulated } from '../components/Live'
import { Badge, Dot, Empty, KeyValue, PageHeader, Panel, Stat, statusTone } from '../components/ui'
import { eventSummary, eventTone } from '../lib/events'
import { fmtRemaining, fmtTime, humanize, short } from '../lib/format'

export function Overview() {
  const { state: s, fetchedAt, now } = useLive()
  if (!s) return <p className="py-16 text-center text-muted">Waiting for the first response from the gateway…</p>
  const e = s.active_epoch
  return (
    <div className="space-y-8">
      <PageHeader
        eyebrow="Overview"
        title={s.safe_mode ? 'SAFE MODE — recovery cannot be authorized' : 'Recovery mesh'}
        description="Every value on this page comes from the backend. Nothing is estimated or filled in."
        aside={<AsOf serverTime={s.server_time} fetchedAt={fetchedAt} />}
      />
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <Panel>
          <Stat value={`${s.quorum.eligible} / ${s.quorum.total}`} label="Eligible peers" hint={`${s.quorum.threshold} needed to authorize`} />
        </Panel>
        <Panel>
          <Stat value={e ? <Badge tone={statusTone(e.status)}>{e.status}</Badge> : '—'} label="Live epoch" hint={e ? `${e.epoch_id}${e.expires_at ? ` · ${fmtRemaining(e.expires_at, now) ?? 'expired'}` : ''}` : 'No epoch in progress'} />
        </Panel>
        <Panel>
          <Stat value={s.open_declarations} label="Declarations awaiting approval" hint={<Link className="underline underline-offset-4" to="/incidents">Incidents</Link>} />
        </Panel>
        <Panel>
          <Stat value={s.audit.events} label="Audit events" hint={`anchored by peers up to #${s.audit.anchored_seq}`} />
        </Panel>
      </div>
      <div className="grid gap-6 lg:grid-cols-[1.4fr_1fr]">
        <Panel title="Recent audit events" description="Newest last; signed and hash-chained by the coordinator.">
          {s.recent_events.length === 0 ? (
            <Empty>No events yet.</Empty>
          ) : (
            <ul className="space-y-2">
              {[...s.recent_events].reverse().map((ev) => (
                <li key={ev.seq} className="flex items-start gap-3 text-[13.5px]">
                  <Dot tone={eventTone(ev.type)} />
                  <span className="min-w-0 flex-1">
                    <span className="text-ink">{humanize(ev.type)}</span> {ev.simulated && <Simulated />}
                    <span className="block truncate text-faint">
                      #{ev.seq} · {ev.actor} · {fmtTime(ev.time)} · {eventSummary(ev.type, ev.payload)}
                    </span>
                  </span>
                </li>
              ))}
            </ul>
          )}
        </Panel>
        <div className="space-y-6">
          <Panel title="Trust configuration">
            <KeyValue
              rows={[
                ['Membership manifest', `v${s.membership_version}`],
                ['Operator directory', `v${s.directory_version}`],
                ['Trust config', `v${s.trust_version}`],
                ['Policy bundle', <span className="font-mono">{short(s.policy_bundle_hash, 10, 6)}</span>],
                ['Issuer keys declared compromised', s.issuers_distrust_declared.length ? s.issuers_distrust_declared.join(', ') : 'none'],
                ['Lab mode', s.lab_mode ? <Badge tone="violet">ON</Badge> : 'off'],
              ]}
            />
          </Panel>
          <Panel title="Advisory analyst" description="Monitoring only. Never an input to any decision.">
            {!s.analyst || s.analyst.status === 'DISABLED' ? (
              <Empty>Not configured (set OLLAMA_URL to enable).</Empty>
            ) : s.analyst.status !== 'READY' ? (
              <p className="text-[13.5px] text-muted">
                {s.analyst.status}
                {s.analyst.error ? ` — ${s.analyst.error}` : ''}
              </p>
            ) : (
              <ul className="list-disc space-y-1 pl-5 text-[13.5px] text-muted">
                {s.analyst.assessments.map((a, i) => (
                  <li key={i}>{a}</li>
                ))}
                <li className="list-none text-faint">
                  {s.analyst.model} · {fmtTime(s.analyst.generated_at)} · advisory
                </li>
              </ul>
            )}
          </Panel>
        </div>
      </div>
    </div>
  )
}
