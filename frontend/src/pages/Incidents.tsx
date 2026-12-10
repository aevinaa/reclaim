import { Fragment, useMemo, useState } from 'react'
import { ChevronDown, ChevronRight, Plus } from 'lucide-react'
import { useBackend, useCoordinatorState } from '../api/BackendProvider'
import { coordinator } from '../api/coordinator'
import { useOperation } from '../api/useOperation'
import { Badge, Button, Dot, Empty, Outcome, PageHeader, Panel, statusTone } from '../components/ui'
import { deriveIncidents, detections } from '../lib/derive'
import { detectionLabel, eventSummary, eventTone } from '../lib/events'
import type { Tone } from '../lib/events'
import { fmtDateTime, fmtDuration, fmtTime, humanize } from '../lib/format'

const CLASS_LABEL: Partial<Record<Tone, string>> = { crimson: 'Critical', warn: 'Warning' }

export function Incidents() {
  const s = useCoordinatorState()
  const { audit } = useBackend()
  const op = useOperation()
  const events = audit?.events ?? []
  const incidents = useMemo(() => deriveIncidents(events, s.epoch), [events, s.epoch])
  const found = useMemo(() => detections(events), [events])
  const [open, setOpen] = useState<string | null>(null)
  const [filter, setFilter] = useState<'all' | 'crimson' | 'warn'>('all')
  const shown = found.filter((e) => filter === 'all' || eventTone(e.event_type) === filter)

  return (
    <div>
      <PageHeader
        eyebrow="Incidents"
        title="Identity Incidents"
        description="Recovery incidents declared on the coordinator, and every security detection recorded in the signed audit chain."
        aside={
          <Button
            variant="primary"
            icon={<Plus className="h-4 w-4" />}
            busy={op.pending === 'declare'}
            disabled={op.disabled}
            onClick={() =>
              void op.run('declare', 'Declare incident', () => coordinator.declare(), (r) => `Opened ${r.data.incident_id} with epoch ${r.data.epoch_id} (${r.data.status}). Votes can now be collected on the Recovery page.`)
            }
          >
            Declare incident
          </Button>
        }
      />
      <div className="mb-6 space-y-3">
        <Outcome outcome={op.outcome} onDismiss={op.clear} />
        <p className="text-[13.5px] text-faint">
          Declaring calls POST /api/recovery/declare. The backend records a fixed reason (“Primary IAM unavailable or untrusted”); it has no field for a free-text
          incident report, so this console does not offer one.
        </p>
      </div>

      <Panel title="Recovery incidents" description={`${incidents.length} declared since the coordinator started`}>
        {incidents.length === 0 ? (
          <Empty>No incident has been declared yet.</Empty>
        ) : (
          <div className="-mx-2 overflow-x-auto">
            <table className="w-full min-w-[760px] text-left text-[14px]">
              <thead className="text-[13px] text-faint">
                <tr>
                  <th className="w-8 px-2 py-2" />
                  <th className="px-2 py-2 font-medium">Incident</th>
                  <th className="px-2 py-2 font-medium">Epoch</th>
                  <th className="px-2 py-2 font-medium">Declared</th>
                  <th className="px-2 py-2 font-medium">By</th>
                  <th className="px-2 py-2 font-medium">Votes</th>
                  <th className="px-2 py-2 font-medium">Time to quorum</th>
                  <th className="px-2 py-2 font-medium">Status</th>
                </tr>
              </thead>
              <tbody>
                {incidents.map((i) => {
                  const expanded = open === i.incidentId
                  return (
                    <Fragment key={i.incidentId}>
                      <tr
                        className="cursor-pointer border-t border-line transition-colors hover:bg-white/[0.03]"
                        onClick={() => setOpen(expanded ? null : i.incidentId)}
                        tabIndex={0}
                        aria-expanded={expanded}
                        onKeyDown={(ev) => (ev.key === 'Enter' || ev.key === ' ') && (ev.preventDefault(), setOpen(expanded ? null : i.incidentId))}
                      >
                        <td className="px-2 py-3 text-faint">{expanded ? <ChevronDown className="h-4 w-4" /> : <ChevronRight className="h-4 w-4" />}</td>
                        <td className="px-2 py-3 font-mono text-ink">{i.incidentId}</td>
                        <td className="px-2 py-3 font-mono text-muted">{i.epochId}</td>
                        <td className="px-2 py-3 text-muted">{fmtDateTime(i.declaredAt)}</td>
                        <td className="px-2 py-3 text-muted">{i.initiator}</td>
                        <td className="px-2 py-3 text-ink">
                          {i.votesAccepted}
                          {i.votesRejected ? <span className="text-warn"> · {i.votesRejected} rejected</span> : null}
                        </td>
                        <td className="px-2 py-3 text-muted">{i.timeToQuorumMs === null ? '—' : fmtDuration(i.timeToQuorumMs)}</td>
                        <td className="px-2 py-3">
                          <Badge tone={i.current ? statusTone(i.status.split(' ')[0]) : i.status === 'BURNED' || i.status === 'REVOKED' ? 'crimson' : 'neutral'}>
                            {i.current ? '● ' : ''}
                            {i.status.split(' · ').map(humanize).join(' · ')}
                          </Badge>
                        </td>
                      </tr>
                      {expanded && (
                        <tr>
                          <td />
                          <td colSpan={7} className="px-2 pb-5">
                            <ol className="space-y-2 border-l border-line pl-5">
                              {i.events.map((e) => (
                                <li key={e.sequence} className="relative text-[13.5px]">
                                  <span className="absolute -left-[25px] top-1.5">
                                    <Dot tone={eventTone(e.event_type)} />
                                  </span>
                                  <span className="text-ink">{humanize(e.event_type)}</span>
                                  <span className="text-faint">
                                    {' '}
                                    · {e.actor} · {fmtTime(e.timestamp)} · #{e.sequence}
                                  </span>
                                  {eventSummary(e.event_type, e.payload) && <p className="text-muted">{eventSummary(e.event_type, e.payload)}</p>}
                                </li>
                              ))}
                            </ol>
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
      </Panel>

      <Panel
        className="mt-6"
        title="Security detections"
        description="Attacks, faults and rejected checks recorded in the audit chain"
        actions={
          <div role="group" aria-label="Filter detections" className="flex rounded-lg p-0.5 ring-1 ring-inset ring-line">
            {(['all', 'crimson', 'warn'] as const).map((f) => (
              <button
                key={f}
                type="button"
                aria-pressed={filter === f}
                onClick={() => setFilter(f)}
                className={`rounded-md px-3 py-1 text-[13px] font-medium transition-colors ${filter === f ? 'bg-white/[0.09] text-ink' : 'text-muted hover:text-ink'}`}
              >
                {f === 'all' ? 'All' : CLASS_LABEL[f]}
              </button>
            ))}
          </div>
        }
      >
        {shown.length === 0 ? (
          <Empty>{found.length ? 'No detections in this class.' : 'No security detections recorded yet. Run a scenario on the Simulation page to generate some.'}</Empty>
        ) : (
          <div className="-mx-2 overflow-x-auto">
            <table className="w-full min-w-[760px] text-left text-[14px]">
              <thead className="text-[13px] text-faint">
                <tr>
                  <th className="px-2 py-2 font-medium">#</th>
                  <th className="px-2 py-2 font-medium">Detection</th>
                  <th className="px-2 py-2 font-medium">Class</th>
                  <th className="px-2 py-2 font-medium">Detail</th>
                  <th className="px-2 py-2 font-medium">Actor</th>
                  <th className="px-2 py-2 font-medium">Detected</th>
                </tr>
              </thead>
              <tbody>
                {shown.map((e) => {
                  const tone = eventTone(e.event_type)
                  return (
                    <tr key={e.sequence} className="border-t border-line align-top">
                      <td className="px-2 py-3 font-mono text-faint">{e.sequence}</td>
                      <td className="px-2 py-3 text-ink">
                        {detectionLabel(e.event_type)}
                        <span className="block font-mono text-[12.5px] text-faint">{e.event_type}</span>
                      </td>
                      <td className="px-2 py-3">
                        <Badge tone={tone}>{CLASS_LABEL[tone] ?? 'Info'}</Badge>
                      </td>
                      <td className="max-w-[340px] px-2 py-3 text-muted">{eventSummary(e.event_type, e.payload) || '—'}</td>
                      <td className="px-2 py-3 font-mono text-[13px] text-muted">{e.actor}</td>
                      <td className="whitespace-nowrap px-2 py-3 text-muted">{fmtDateTime(e.timestamp)}</td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        )}
        <p className="mt-4 text-[13px] text-faint">The backend does not assign severities. “Class” is this console’s grouping of event types (see src/lib/events.ts).</p>
      </Panel>
    </div>
  )
}
