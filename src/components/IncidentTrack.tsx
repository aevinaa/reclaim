import type { KeyboardEvent } from 'react'
import { fmtDate, fmtTime } from '../lib/format'
import type { Incident, IncidentSeverity } from '../types'

/*
 * INCIDENT PROGRESSION — one lane per incident on a shared time axis.
 * The bar spans detection to resolution (or to the snapshot while still
 * open); ticks mark each recorded event in its history. Colour and weight
 * encode severity. Selecting a lane opens the incident for inspection.
 */

const sevColor: Record<IncidentSeverity, string> = {
  CRITICAL: '#d9604e',
  HIGH: '#d8a344',
  MEDIUM: '#8aa9bd',
  LOW: '#636f75',
}
const sevHeight: Record<IncidentSeverity, number> = { CRITICAL: 14, HIGH: 10, MEDIUM: 7, LOW: 5 }

/** Four-step severity meter: filled steps = severity. */
export function SeverityMeter({ severity }: { severity: IncidentSeverity }) {
  const level = { LOW: 1, MEDIUM: 2, HIGH: 3, CRITICAL: 4 }[severity]
  return (
    <span className="inline-flex items-end gap-[2px]" aria-hidden>
      {[1, 2, 3, 4].map((n) => (
        <span key={n} className="w-[4px]" style={{ height: 4 + n * 3, background: n <= level ? sevColor[severity] : 'var(--color-line-strong)' }} />
      ))}
    </span>
  )
}

interface IncidentTrackProps {
  incidents: Incident[]
  snapshotAt: string
  selectedId: string | null
  onSelect: (id: string) => void
}

export function IncidentTrack({ incidents, snapshotAt, selectedId, onSelect }: IncidentTrackProps) {
  const W = 1000
  const LABEL = 250
  const TOP = 46
  const LANE = 46
  const H = TOP + incidents.length * LANE + 16
  const day = snapshotAt.slice(0, 10)
  const sameDay = incidents.filter((i) => i.detectedAt.startsWith(day)).map((i) => Date.parse(i.detectedAt))
  const minute = 60000
  const start = Math.floor((Math.min(...sameDay) - 3 * minute) / (5 * minute)) * 5 * minute
  const end = Date.parse(snapshotAt) + 1 * minute
  const x = (t: number) => LABEL + ((Math.max(start, Math.min(end, t)) - start) / (end - start)) * (W - LABEL - 20)
  const ticks: number[] = []
  for (let t = start; t <= end; t += minute) ticks.push(t)
  const snapX = x(Date.parse(snapshotAt))

  const onKey = (e: KeyboardEvent<SVGGElement>, id: string) => {
    if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault()
      onSelect(id)
    }
  }

  return (
    <svg viewBox={`0 0 ${W} ${H}`} className="block h-auto w-full" role="group" aria-label="Incident progression on a shared time axis">
      {/* axis */}
      {ticks.map((t) => {
        const major = new Date(t).getUTCMinutes() % 5 === 0
        const tx = x(t)
        return (
          <g key={t} aria-hidden>
            <line x1={tx} y1={TOP - (major ? 12 : 6)} x2={tx} y2={major ? H - 10 : TOP} stroke={major ? '#24485c' : '#1c3646'} />
            {major && (
              <text x={tx} y={TOP - 18} textAnchor="middle" fontFamily="var(--font-mono)" fontSize="11" fill="#7fa3b5">
                {new Date(t).toISOString().slice(11, 16)}
              </text>
            )}
          </g>
        )
      })}
      <line x1={snapX} y1={TOP - 14} x2={snapX} y2={H - 6} stroke="#ebe6dc" strokeDasharray="3 3" aria-hidden />
      <text x={snapX - 6} y={TOP - 30} textAnchor="end" fontFamily="var(--font-mono)" fontSize="10.5" letterSpacing="1.2" fill="#ebe6dc" aria-hidden>
        SNAPSHOT {fmtTime(snapshotAt)}Z
      </text>

      {/* lanes */}
      {incidents.map((inc, n) => {
        const y = TOP + n * LANE + LANE / 2
        const t0 = Date.parse(inc.detectedAt)
        const settled = inc.status === 'RESOLVED' || inc.status === 'CONTAINED'
        const t1 = settled ? Date.parse(inc.updatedAt) : Date.parse(snapshotAt)
        const before = t0 < start
        const x0 = x(t0)
        const x1 = Math.max(x(t1), x0 + 6)
        const h = sevHeight[inc.severity]
        const color = sevColor[inc.severity]
        const selected = selectedId === inc.id
        const title = inc.title.length > 30 ? `${inc.title.slice(0, 29)}…` : inc.title
        return (
          <g
            key={inc.id}
            role="button"
            tabIndex={0}
            aria-pressed={selected}
            aria-label={`Inspect ${inc.id}: ${inc.title}, ${inc.severity.toLowerCase()}, ${inc.status.toLowerCase()}`}
            onClick={() => onSelect(inc.id)}
            onKeyDown={(e) => onKey(e, inc.id)}
            className="cursor-pointer outline-none [&:focus-visible>rect:first-child]:stroke-[#3db39f]"
          >
            <rect x={0} y={y - LANE / 2 + 2} width={W} height={LANE - 4} fill={selected ? '#16303f' : 'transparent'} stroke="transparent" className="transition-colors hover:fill-[#132b39]" />
            <text x={12} y={y} dy="0.35em" fontFamily="var(--font-mono)" fontSize="11" fill="#6f93a5">
              R-{String(n + 1).padStart(2, '0')}
            </text>
            <text x={52} y={y} dy="0.35em" fontFamily="var(--font-sans)" fontSize="14" fill={selected ? '#ebe6dc' : '#c8d3d8'}>
              {title}
            </text>
            <rect x={x0} y={y - h / 2} width={x1 - x0} height={h} fill={color} opacity={settled ? 0.55 : 1} />
            {!settled && <path d={`M ${x1} ${y - h / 2 - 3} L ${x1 + 7} ${y} L ${x1} ${y + h / 2 + 3} Z`} fill={color} />}
            {inc.history.map((h2, k) => (
              <line key={k} x1={x(Date.parse(h2.at))} y1={y - h / 2 - 5} x2={x(Date.parse(h2.at))} y2={y + h / 2 + 5} stroke="#ebe6dc" strokeWidth={1} opacity={0.8} />
            ))}
            {before && (
              <text x={LABEL + 4} y={y - h / 2 - 7} fontFamily="var(--font-mono)" fontSize="10" fill="#7fa3b5">
                ◂ {fmtDate(inc.detectedAt).slice(0, 6)} {fmtTime(inc.detectedAt).slice(0, 5)}Z
              </text>
            )}
          </g>
        )
      })}
    </svg>
  )
}
