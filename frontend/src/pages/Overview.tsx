import { useMemo } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { ArrowRight, ShieldCheck } from 'lucide-react'
import { useBackend, useCoordinatorState } from '../api/BackendProvider'
import { LayerStack } from '../components/LayerStack'
import { Badge, Button, Dot, Panel, Stat, statusTone } from '../components/ui'
import { chainStats, deriveIncidents } from '../lib/derive'
import { eventSummary, eventTone } from '../lib/events'
import { fmtAgo, fmtDuration, fmtRemaining, fmtTime, humanize } from '../lib/format'

export function Overview() {
  const s = useCoordinatorState()
  const { audit } = useBackend()
  const navigate = useNavigate()
  const events = audit?.events ?? s.events
  const incidents = useMemo(() => deriveIncidents(events, s.epoch), [events, s.epoch])
  const stats = useMemo(() => chainStats(events, incidents), [events, incidents])

  const verified = s.metrics.phoenix_peers_verified
  const total = s.metrics.phoenix_peers_total
  const capsule = s.capsules[0]
  const compromised = s.primary_iam === 'COMPROMISED'
  const visual = s.recovery_mesh === 'ACTIVE' ? 'active' : compromised ? 'alert' : 'active'

  const status: [string, string][] = [
    ['Primary IAM', s.primary_iam],
    ['Application', s.application_status],
    ['Security level', s.security_level],
    ['Recovery mesh', s.recovery_mesh],
    ['Trust capsule', capsule?.status ?? '—'],
  ]

  return (
    <div>
      {/* Hero */}
      <section className="grid items-center gap-10 pb-6 pt-14 sm:pt-20 lg:grid-cols-[minmax(0,1.1fr)_minmax(0,0.9fr)]">
        <div className="fade-in">
          <p className="eyebrow">Identity recovery</p>
          <h1 className="display mt-4 text-[42px] text-ink sm:text-[56px]">
            Decentralized identity recovery for <span className="text-crimson">compromised IAM</span>
          </h1>
          <p className="mt-6 max-w-xl text-[17px] leading-relaxed text-muted">
            When the primary identity provider can no longer be trusted, {total} independent peers authorize a short-lived recovery epoch. Every vote is an Ed25519
            signature and every step is written to a signed audit chain.
          </p>
          <div className="mt-9 flex flex-wrap gap-3">
            <Button variant="primary" onClick={() => navigate('/recovery')} icon={null}>
              {s.epoch ? 'Open recovery' : 'Initiate recovery'} <ArrowRight className="h-4 w-4" />
            </Button>
            <Button onClick={() => navigate('/network')}>View network</Button>
          </div>
        </div>
        <div className="flex justify-center lg:justify-end">
          <LayerStack frame icon={<ShieldCheck className="h-9 w-9" strokeWidth={1.5} />} state={visual} size={380} label="Layered trust: capsule, epoch and quorum around the protected identity" />
        </div>
      </section>

      {/* Figures from the audit chain */}
      <section aria-label="Recovery figures" className="fade-in grid gap-8 border-y border-line py-8 sm:grid-cols-3 sm:gap-0 sm:divide-x sm:divide-line">
        <div className="sm:pr-8">
          <Stat value={stats.declared} label="Recovery incidents declared" hint={`${stats.events} audit events since ${fmtTime(stats.since)}`} />
        </div>
        <div className="sm:px-8">
          <Stat
            value={stats.quorumRate === null ? '—' : `${Math.round(stats.quorumRate * 100)}%`}
            label="Reached quorum"
            hint={stats.declared ? `${stats.authorized} of ${stats.declared} epochs authorized` : 'No epochs declared yet'}
          />
        </div>
        <div className="sm:pl-8">
          <Stat
            value={stats.meanTimeToQuorumMs === null ? '—' : fmtDuration(stats.meanTimeToQuorumMs)}
            label="Mean time to quorum"
            hint="Declaration to EPOCH_AUTHORIZED"
          />
        </div>
      </section>

      <div className="mt-10 grid items-start gap-6 lg:grid-cols-[minmax(0,1fr)_minmax(0,1fr)]">
        <Panel title="System status" description="GET /api/state">
          <ul className="divide-y divide-line">
            {status.map(([k, v]) => (
              <li key={k} className="flex items-center justify-between py-3 text-[14.5px]">
                <span className="text-muted">{k}</span>
                <Badge tone={statusTone(v)}>{humanize(v)}</Badge>
              </li>
            ))}
            <li className="flex items-center justify-between py-3 text-[14.5px]">
              <span className="text-muted">Verified peers</span>
              <span className="flex items-center gap-2 text-ink">
                <Dot tone={verified >= s.quorum.threshold ? 'ok' : 'crimson'} />
                {verified} of {total} · threshold {s.quorum.threshold}
              </span>
            </li>
          </ul>
        </Panel>

        <Panel
          title="Current recovery epoch"
          description={s.epoch ? `Incident ${s.epoch.incident_id}` : 'No epoch is open'}
          actions={
            <Link to="/recovery" className="text-[13.5px] text-muted hover:text-ink">
              Details →
            </Link>
          }
        >
          {s.epoch ? (
            <div className="space-y-4">
              <div className="flex flex-wrap items-center gap-3">
                <span className="font-mono text-[22px] font-light text-ink">{s.epoch.epoch_id}</span>
                <Badge tone={statusTone(s.epoch.status)}>{s.epoch.status}</Badge>
                {s.epoch.revocation_state !== 'NONE' && <Badge tone="crimson">{humanize(s.epoch.revocation_state)}</Badge>}
              </div>
              <div>
                <div className="flex justify-between text-[13.5px] text-muted">
                  <span>Signatures</span>
                  <span className="text-ink">
                    {s.quorum.votes} / {s.quorum.threshold}
                  </span>
                </div>
                <div className="mt-2 h-1.5 overflow-hidden rounded-full bg-white/[0.06]">
                  <div className="h-full rounded-full bg-crimson transition-[width] duration-700" style={{ width: `${Math.min(100, (s.quorum.votes / s.quorum.threshold) * 100)}%` }} />
                </div>
              </div>
              <p className="text-[14px] text-muted">
                Expires {fmtTime(s.epoch.expires_at)}
                {fmtRemaining(s.epoch.expires_at) ? ` · ${fmtRemaining(s.epoch.expires_at)} left` : ' · expired'}
              </p>
            </div>
          ) : (
            <p className="text-[14.5px] text-muted">
              Recovery is dormant. An epoch is opened by declaring an incident on the Recovery page{s.automation.enabled ? ', or automatically when the primary IAM is compromised (automatic recovery is on)' : ''}.
            </p>
          )}
        </Panel>
      </div>

      <Panel
        className="mt-6"
        title="Recent activity"
        description="Latest signed audit events"
        actions={
          <Link to="/audit" className="text-[13.5px] text-muted hover:text-ink">
            Full history →
          </Link>
        }
      >
        <ol className="divide-y divide-line">
          {[...s.events]
            .reverse()
            .slice(0, 8)
            .map((e) => (
              <li key={e.sequence} className="grid grid-cols-[auto_minmax(0,1fr)_auto] items-start gap-4 py-3 text-[14px]">
                <Dot tone={eventTone(e.event_type)} />
                <div className="min-w-0 -mt-1">
                  <p className="text-ink">{humanize(e.event_type)}</p>
                  <p className="truncate text-[13px] text-faint">
                    {e.actor}
                    {eventSummary(e.event_type, e.payload) ? ` · ${eventSummary(e.event_type, e.payload)}` : ''}
                  </p>
                </div>
                <span className="-mt-0.5 whitespace-nowrap text-[13px] text-faint">{fmtAgo(e.timestamp)}</span>
              </li>
            ))}
        </ol>
      </Panel>
    </div>
  )
}
