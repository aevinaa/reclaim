import { useMemo, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { Search, X } from 'lucide-react'
import { BlueprintPanel, DetailList, Masthead, PaperSheet, TitleBlock } from '../components/Panel'
import { IncidentTrack, SeverityMeter } from '../components/IncidentTrack'
import { DataTable } from '../components/DataTable'
import type { Column } from '../components/DataTable'
import { StatusText } from '../components/StatusBadge'
import { Timeline } from '../components/Timeline'
import { Button, ButtonLink, GlassSelect, IconButton, SegmentedControl } from '../components/Button'
import { DATA_SOURCE, incidents } from '../data/mockData'
import { fmtDate, fmtDateTime, fmtTime, titleCase } from '../lib/format'
import { incidentStatusTone, severityTone, toneText } from '../lib/status'
import type { Incident, IncidentSeverity, IncidentStatus } from '../types'

const SEVERITIES: IncidentSeverity[] = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']
const STATUSES: IncidentStatus[] = ['OPEN', 'INVESTIGATING', 'CONTAINED', 'RESOLVED']

/** Severity as text; only critical and high are coloured. */
function Severity({ s }: { s: IncidentSeverity }) {
  const tone = severityTone[s]
  const loud = tone === 'crit' || tone === 'warn'
  return (
    <span className={`kicker inline-flex items-center gap-2 ${loud ? toneText[tone] : 'text-muted'}`}>
      <SeverityMeter severity={s} />
      {s}
    </span>
  )
}

/** Status: open work gets an amber marker; settled states stay quiet. */
function Status({ s }: { s: IncidentStatus }) {
  const tone = incidentStatusTone[s]
  return <StatusText tone={tone === 'warn' ? 'warn' : 'neutral'}>{titleCase(s)}</StatusText>
}

export function Incidents() {
  const [params, setParams] = useSearchParams()
  const [query, setQuery] = useState('')
  const [severity, setSeverity] = useState<IncidentSeverity | 'ALL'>('ALL')
  const [status, setStatus] = useState<IncidentStatus | 'ALL'>('ALL')

  const selectedId = params.get('id')
  const selected = incidents.find((i) => i.id === selectedId) ?? null

  const select = (id: string | null) => {
    const next = new URLSearchParams(params)
    if (id) next.set('id', id)
    else next.delete('id')
    setParams(next, { replace: true })
  }

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase()
    return incidents.filter((i) => {
      if (severity !== 'ALL' && i.severity !== severity) return false
      if (status !== 'ALL' && i.status !== status) return false
      if (!q) return true
      return [i.id, i.title, i.category, i.source, i.summary, ...i.components].join(' ').toLowerCase().includes(q)
    })
  }, [query, severity, status])

  const unresolved = incidents.filter((i) => i.status !== 'RESOLVED')
  const critical = unresolved.filter((i) => i.severity === 'CRITICAL')
  const counts = {
    open: incidents.filter((i) => i.status === 'OPEN' || i.status === 'INVESTIGATING').length,
    contained: incidents.filter((i) => i.status === 'CONTAINED').length,
    resolved: incidents.filter((i) => i.status === 'RESOLVED').length,
  }
  const filtersActive = query !== '' || severity !== 'ALL' || status !== 'ALL'
  const clear = () => {
    setQuery('')
    setSeverity('ALL')
    setStatus('ALL')
  }

  const columns: Column<Incident>[] = [
    {
      key: 'no',
      header: 'No.',
      hideBelow: 'md',
      render: (i) => <span className="font-mono text-[12px] text-faint">R-{String(incidents.indexOf(i) + 1).padStart(2, '0')}</span>,
    },
    {
      key: 'title',
      header: 'Incident',
      render: (i) => (
        <div className="min-w-0 max-w-[30rem]">
          <div className="truncate text-[16px] text-ink">{i.title}</div>
          <div className="mt-1 truncate font-mono text-[12px] text-faint">
            {i.id} · {i.category.toUpperCase()}
          </div>
        </div>
      ),
    },
    { key: 'sev', header: 'Severity', render: (i) => <Severity s={i.severity} /> },
    { key: 'status', header: 'Status', render: (i) => <Status s={i.status} /> },
    {
      key: 'components',
      header: 'Affected',
      hideBelow: '2xl',
      render: (i) => <span className="block max-w-[14rem] truncate text-[13.5px] text-muted">{i.components.join(', ')}</span>,
    },
    {
      key: 'detected',
      header: 'Detected (UTC)',
      hideBelow: '2xl',
      align: 'right',
      render: (i) => (
        <span className="font-mono text-[12.5px] leading-5 tabular">
          <span className="block text-muted">{fmtTime(i.detectedAt)}Z</span>
          <span className="block text-faint">{fmtDate(i.detectedAt).slice(0, 6)}</span>
        </span>
      ),
    },
  ]

  return (
    <div className="space-y-16">
      <Masthead
        kicker="Incident register"
        size="lg"
        title={
          <>
            <span className="tabular">{String(unresolved.length).padStart(2, '0')}</span> incidents
            <br />
            need attention.
          </>
        }
        lede={critical.map((c) => (
          <p key={c.id}>
            <span className="kicker mr-2 text-crit">Critical</span>
            <span className="text-ink">{c.title}</span> at {fmtTime(c.detectedAt)}Z. {c.response.split('. ')[0]}.
          </p>
        ))}
        aside={
          <TitleBlock
            heading="Register summary"
            className="xl:w-[300px]"
            rows={[
              ['Total', `${incidents.length}`],
              ['Critical', `${critical.length} open`],
              ['Open', <span key="o" className={counts.open ? 'text-warn' : ''}>{counts.open} incl. investigating</span>],
              ['Contained', `${counts.contained}`],
              ['Resolved', `${counts.resolved}`],
            ]}
          />
        }
      />

      <BlueprintPanel
        label="Fig. 3"
        caption="Incident progression — bar = detection to resolution (arrow: still open), ticks = recorded events, weight = severity"
        meta="Select a lane to inspect"
        cols={12}
        rows={incidents.length}
        bodyClassName="px-2 py-4 sm:px-4"
      >
        <div className="-mx-2 overflow-x-auto px-2">
          <div className="min-w-[760px]">
            <IncidentTrack incidents={incidents} snapshotAt={DATA_SOURCE.snapshotAt} selectedId={selectedId} onSelect={(id) => select(id)} />
          </div>
        </div>
      </BlueprintPanel>

      <div className="grid gap-x-12 gap-y-12 xl:grid-cols-[minmax(0,1fr)_minmax(0,390px)]">
        <section className="min-w-0" aria-label="Incident list">
          <div className="flex flex-wrap items-center gap-x-5 gap-y-3 pb-5">
            <label className="relative min-w-[15rem] flex-1">
              <span className="sr-only">Search incidents</span>
              <Search className="pointer-events-none absolute left-4 top-1/2 h-4 w-4 -translate-y-1/2 text-faint" aria-hidden />
              <input
                type="search"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Search ID, title, component…"
                className="h-10 w-full rounded-full bg-white/[0.045] pl-11 pr-4 text-[15px] text-ink ring-1 ring-white/[0.07] transition-shadow placeholder:text-faint focus:outline-none focus:ring-2 focus:ring-accent/50"
              />
            </label>
            <div className="flex flex-wrap items-center gap-x-5 gap-y-2">
              <SegmentedControl
                label="Filter by severity"
                value={severity}
                onChange={setSeverity}
                options={(['ALL', ...SEVERITIES] as const).map((s) => ({ value: s, label: s === 'ALL' ? 'All' : titleCase(s) }))}
              />
              <GlassSelect aria-label="Filter by status" value={status} onChange={(e) => setStatus(e.target.value as IncidentStatus | 'ALL')}>
                <option value="ALL">Any status</option>
                {STATUSES.map((s) => (
                  <option key={s} value={s}>
                    {titleCase(s)}
                  </option>
                ))}
              </GlassSelect>
              {filtersActive && (
                <Button size="sm" onClick={clear} className="fade-in">
                  Clear
                </Button>
              )}
            </div>
          </div>
          <p className="pb-2 text-[13px] text-faint">
            {filtered.length} of {incidents.length} entries
          </p>
          <DataTable
            caption="Incidents"
            columns={columns}
            rows={filtered}
            rowKey={(i) => i.id}
            selectedKey={selectedId}
            onRowClick={(i) => select(i.id)}
            empty={
              <span className="flex flex-col items-center gap-4 py-6">
                <span>No incidents match these filters.</span>
                <Button size="sm" onClick={clear}>
                  Clear filters
                </Button>
              </span>
            }
          />
        </section>

        <aside className="min-w-0 xl:sticky xl:top-24 xl:self-start" aria-live="polite">
          <PaperSheet
            header={[
              ['Case file', selected ? selected.id : '—'],
              ['Opened', selected ? `${fmtTime(selected.detectedAt)}Z` : '—'],
            ]}
            bodyClassName="px-6 pb-7"
          >
          {selected && (
            <p
              className={`mt-5 inline-flex items-center gap-2 rounded-full px-3.5 py-1 text-[13px] font-semibold ${
                selected.severity === 'CRITICAL' ? 'bg-crit/15 text-crit' : selected.severity === 'HIGH' ? 'bg-warn/15 text-warn' : 'bg-white/[0.06] text-muted'
              }`}
            >
              <span className={`h-2 w-2 rounded-full ${selected.severity === 'CRITICAL' ? 'bg-crit' : selected.severity === 'HIGH' ? 'bg-warn' : 'bg-faint'}`} aria-hidden />
              {titleCase(selected.severity)} · {titleCase(selected.status)}
            </p>
          )}
          {selected ? (
            <IncidentDetails incident={selected} onClose={() => select(null)} />
          ) : (
            <div className="pt-6">
              <p className="font-display text-[22px] font-semibold tracking-[-0.02em] text-ink">No incident selected</p>
              <p className="mt-2 text-[15px] leading-relaxed text-muted">Select an incident to read its summary, the response taken and its event history.</p>
            </div>
          )}
          </PaperSheet>
        </aside>
      </div>
    </div>
  )
}

function IncidentDetails({ incident: i, onClose }: { incident: Incident; onClose: () => void }) {
  return (
    <div className="fade-in pt-5">
      <div className="flex items-start justify-between gap-4">
        <div className="min-w-0">
          <p className="kicker text-faint">
            {i.id} · {i.category}
          </p>
          <h3 className="mt-2.5 font-display text-[26px] font-semibold leading-[1.1] tracking-[-0.02em] text-ink">{i.title}</h3>
          <p className="mt-2 flex flex-wrap gap-x-4 text-[14.5px]">
            <Severity s={i.severity} />
            <Status s={i.status} />
          </p>
        </div>
        <IconButton label="Close incident details" onClick={onClose} className="-mr-1">
          <X className="h-4 w-4" />
        </IconButton>
      </div>

      <p className="mt-5 text-[15px] leading-relaxed text-ink">{i.summary}</p>
      <h4 className="eyebrow mt-7 text-faint">Response taken</h4>
      <p className="mt-1.5 text-[15px] leading-relaxed text-muted">{i.response}</p>

      <div className="mt-6">
        <DetailList
          labelWidth="7.5rem"
          items={[
            { label: 'Detected', value: fmtDateTime(i.detectedAt) },
            { label: 'Last update', value: fmtDateTime(i.updatedAt) },
            { label: 'Source', value: i.source },
            { label: 'Affected', value: i.components.join(', ') },
            ...(i.epochId
              ? [{ label: 'Recovery Epoch', value: <Link to="/recovery" className="font-mono text-[13.5px] text-accent hover:underline">{i.epochId}</Link> }]
              : []),
            ...(i.peerId
              ? [{ label: 'Peer', value: <Link to={`/peers?peer=${i.peerId}`} className="font-mono text-[13.5px] text-accent hover:underline">{i.peerId}</Link> }]
              : []),
          ]}
        />
      </div>

      {(i.peerId || i.epochId) && (
        <div className="mt-6 flex flex-wrap gap-2.5">
          {i.peerId && (
            <ButtonLink to={`/peers?peer=${i.peerId}`} size="sm" arrow>
              Inspect {i.peerId}
            </ButtonLink>
          )}
          {i.epochId && (
            <ButtonLink to="/recovery" size="sm" arrow>
              Open Recovery Epoch
            </ButtonLink>
          )}
        </div>
      )}

      <h4 className="eyebrow mb-4 mt-9 text-faint">Event history</h4>
      <Timeline
        origin={i.detectedAt}
        items={i.history.map((h, idx) => ({
          id: `${i.id}-${idx}`,
          title: <span className="font-normal">{h.message}</span>,
          at: h.at,
          state: 'complete' as const,
          description: <span className="font-mono text-[12px] text-faint">{h.actor}</span>,
        }))}
      />
    </div>
  )
}
