import type { ReactNode } from 'react'
import { fmtOffset, fmtTime } from '../lib/format'
import type { RecoveryStage, StageState } from '../types'

/*
 * Recovery progression: the eight stages as a numbered sequence. Large
 * numerals carry the order; a rail carries completion (teal up to the work
 * done, amber at the current stage, neutral beyond); times sit in a right
 * margin as UTC and elapsed time since detection.
 */

const numeralTone: Record<StageState, string> = {
  complete: 'text-ink/85',
  active: 'text-warn',
  pending: 'text-faint/60',
  failed: 'text-crit',
}

const stateLabel: Record<StageState, string> = {
  complete: 'Complete',
  active: 'In progress',
  pending: 'Pending',
  failed: 'Failed',
}

function RailMarker({ state }: { state: StageState }) {
  if (state === 'active') {
    return (
      <span className="flex h-[13px] w-[13px] items-center justify-center border border-warn bg-canvas">
        <span className="h-[5px] w-[5px] bg-warn" />
      </span>
    )
  }
  const cls = state === 'complete' ? 'bg-accent' : state === 'failed' ? 'bg-crit' : 'border border-line-strong bg-canvas'
  return <span className={`h-[9px] w-[9px] ${cls}`} />
}

export function RecoveryProgression({ stages, origin }: { stages: RecoveryStage[]; origin: string }) {
  return (
    <ol>
      {stages.map((s, i) => {
        const last = i === stages.length - 1
        const next = stages[i + 1]
        const railDone = s.state === 'complete' && next && next.state !== 'pending'
        const active = s.state === 'active'
        return (
          <li
            key={s.key}
            className={`relative grid grid-cols-[3.25rem_13px_minmax(0,1fr)] gap-x-4 sm:grid-cols-[4.75rem_13px_minmax(0,1fr)_7.5rem] sm:gap-x-6 ${
              active ? 'before:absolute before:-inset-x-4 before:inset-y-0 before:bg-warn/[0.045] before:content-[""]' : ''
            }`}
          >
            <span className={`display relative pt-3 text-right text-[34px] font-light tabular sm:text-[48px] ${numeralTone[s.state]}`} aria-hidden>
              {String(i + 1).padStart(2, '0')}
            </span>
            <span className="relative flex flex-col items-center">
              <span className={`w-px ${i === 0 ? 'bg-transparent' : stages[i - 1].state === 'complete' ? 'bg-accent/55' : 'bg-line-strong'} h-[26px]`} />
              <RailMarker state={s.state} />
              {!last && <span className={`w-px flex-1 ${railDone ? 'bg-accent/55' : 'bg-line-strong'}`} />}
            </span>
            <div className={`relative min-w-0 pt-[18px] ${last ? 'pb-4' : 'pb-9'}`}>
              <h3 className={`font-display text-[19px] font-semibold leading-tight tracking-[-0.015em] ${s.state === 'pending' ? 'text-muted' : 'text-ink'}`}>
                <span className="sr-only">Stage {i + 1}: </span>
                {s.title}
                <span className="sr-only"> — {stateLabel[s.state]}</span>
                {active && <span className="kicker ml-3 align-middle text-warn">In progress</span>}
              </h3>
              <p className="mt-1.5 text-[15px] text-muted">{s.description}</p>
              {s.detail && <p className={`mt-2.5 text-[14px] leading-relaxed ${active ? 'text-ink' : 'text-faint'}`}>{s.detail}</p>}
              {s.at && (
                <p className="mt-2 font-mono text-[12.5px] text-faint sm:hidden">
                  {fmtTime(s.at)}Z · {fmtOffset(origin, s.at)}
                </p>
              )}
            </div>
            <div className="relative hidden pt-[20px] text-right font-mono text-[12.5px] leading-5 sm:block">
              {s.at && (
                <>
                  <span className="block text-muted">{fmtTime(s.at)}Z</span>
                  <span className="block text-faint">{fmtOffset(origin, s.at)}</span>
                </>
              )}
            </div>
          </li>
        )
      })}
    </ol>
  )
}

/** Compact eight-cell strip used where the full progression would be too much. */
export function StageStrip({ stages, caption }: { stages: RecoveryStage[]; caption?: ReactNode }) {
  return (
    <div>
      <ol className="grid grid-cols-8 gap-x-1">
        {stages.map((s, i) => (
          <li key={s.key} className="min-w-0" title={s.title}>
            <span
              className={`block h-[3px] ${s.state === 'complete' ? 'bg-accent' : s.state === 'active' ? 'bg-warn' : 'bg-line-strong'}`}
              aria-hidden
            />
            <span className={`display mt-3 block text-[26px] font-light tabular ${numeralTone[s.state]}`}>
              {String(i + 1).padStart(2, '0')}
              <span className="sr-only">
                {' '}
                {s.title}: {stateLabel[s.state]}
              </span>
            </span>
          </li>
        ))}
      </ol>
      {caption && <div className="mt-3 text-[14px] text-muted">{caption}</div>}
    </div>
  )
}

/*
 * RECOVERY JOURNEY — the eight stages as connected stations on a drawing
 * board. Each connection carries the state change it represents; the path
 * routes back like a plotter return between the two rows. Completed
 * connections are solid teal, the one leading into the current stage is
 * amber, and anything ahead is a dashed construction line.
 */
export function RecoveryJourney({ stages, origin, transitions, ground = '#0f1f2b' }: { stages: RecoveryStage[]; origin: string; transitions: string[]; ground?: string }) {
  const W = 1040
  const H = 420
  const xs = [118, 358, 598, 838]
  const ys = [104, 296]
  const at = (i: number) => ({ x: xs[i % 4], y: ys[Math.floor(i / 4)] })
  const C = { teal: '#3db39f', warn: '#d8a344', ink: '#ebe6dc', muted: '#a9c0cb', faint: '#6f93a5', rule: '#3a5d70' }
  const r = 28

  const segState = (i: number): 'done' | 'into' | 'ahead' => {
    const a = stages[i].state
    const b = stages[i + 1].state
    if (a === 'complete' && b === 'complete') return 'done'
    if (a === 'complete' && b === 'active') return 'into'
    return 'ahead'
  }
  const segStroke = { done: C.teal, into: C.warn, ahead: C.rule }

  return (
    <svg viewBox={`0 0 ${W} ${H}`} className="block h-auto w-full" role="img" aria-label={`Recovery journey: ${stages.filter((s) => s.state === 'complete').length} of ${stages.length} stages complete.`}>
      {/* connections */}
      {stages.slice(0, -1).map((_, i) => {
        const st = segState(i)
        const a = at(i)
        const b = at(i + 1)
        const routed = i === 3
        const d = routed
          ? `M ${a.x + r} ${a.y} H 968 Q 990 ${a.y} 990 ${a.y + 22} V ${(ys[0] + ys[1]) / 2 - 22} Q 990 ${(ys[0] + ys[1]) / 2} 968 ${(ys[0] + ys[1]) / 2} H 62 Q 40 ${(ys[0] + ys[1]) / 2} 40 ${(ys[0] + ys[1]) / 2 + 22} V ${b.y - 22} Q 40 ${b.y} 62 ${b.y} H ${b.x - r}`
          : `M ${a.x + r} ${a.y} H ${b.x - r}`
        const lx = routed ? W / 2 : (a.x + b.x) / 2
        const ly = routed ? (ys[0] + ys[1]) / 2 + 20 : a.y - 12
        return (
          <g key={`seg-${i}`}>
            <path d={d} fill="none" stroke={segStroke[st]} strokeWidth={st === 'ahead' ? 1.25 : 2.5} strokeDasharray={st === 'ahead' ? '5 6' : undefined} />
            {transitions[i] && (
              <text x={lx} y={ly} textAnchor="middle" fontFamily="var(--font-mono)" fontSize="10.5" letterSpacing="1.2" fill={st === 'ahead' ? C.faint : C.muted} stroke={ground} strokeWidth={5} paintOrder="stroke">
                {transitions[i]}
              </text>
            )}
            {!routed && <path d={`M ${b.x - r - 7} ${b.y - 4} L ${b.x - r - 1} ${b.y} L ${b.x - r - 7} ${b.y + 4}`} fill="none" stroke={segStroke[st]} strokeWidth={1.5} />}
          </g>
        )
      })}

      {/* stations */}
      {stages.map((s, i) => {
        const p = at(i)
        const complete = s.state === 'complete'
        const active = s.state === 'active'
        return (
          <g key={s.key}>
            <text x={p.x} y={p.y - r - 14} textAnchor="middle" fontFamily="var(--font-mono)" fontSize="10" letterSpacing="1.4" fill={C.faint}>
              STAGE {String(i + 1).padStart(2, '0')}
            </text>
            {active && <circle cx={p.x} cy={p.y} r={r + 9} fill="none" stroke={C.warn} strokeDasharray="3 4" />}
            <circle cx={p.x} cy={p.y} r={r} fill={complete ? C.teal : ground} stroke={complete ? 'none' : active ? C.warn : C.rule} strokeWidth={active ? 2.5 : 1.5} />
            <text x={p.x} y={p.y} dy="0.36em" textAnchor="middle" fontFamily="var(--font-display)" fontSize="22" fontWeight={600} fill={complete ? ground : active ? C.warn : C.faint}>
              {String(i + 1).padStart(2, '0')}
            </text>
            <text x={p.x} y={p.y + r + 26} textAnchor="middle" fontFamily="var(--font-sans)" fontSize="14.5" fontWeight={500} fill={s.state === 'pending' ? C.muted : C.ink}>
              {s.title}
            </text>
            {s.at && (
              <text x={p.x} y={p.y + r + 46} textAnchor="middle" fontFamily="var(--font-mono)" fontSize="11.5" fill={active ? C.warn : C.faint}>
                {fmtTime(s.at)}Z · {fmtOffset(origin, s.at)}
              </text>
            )}
          </g>
        )
      })}
    </svg>
  )
}
