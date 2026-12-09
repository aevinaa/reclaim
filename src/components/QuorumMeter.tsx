import { titleCase } from '../lib/format'
import type { PeerId, VoteStatus } from '../types'

export interface QuorumSlot {
  peerId: PeerId
  status: VoteStatus
}

const order: Record<VoteStatus, number> = { APPROVED: 0, PENDING: 1, NO_RESPONSE: 2, NOT_ELIGIBLE: 3 }

const fill: Record<VoteStatus, string> = {
  APPROVED: 'bg-accent',
  PENDING: 'bg-line-strong',
  NO_RESPONSE: 'bg-line-strong',
  NOT_ELIGIBLE: 'hatch bg-surface',
}

const statusText: Record<VoteStatus, string> = {
  APPROVED: 'text-ink',
  PENDING: 'text-muted',
  NO_RESPONSE: 'text-warn',
  NOT_ELIGIBLE: 'text-muted',
}

/**
 * Linear quorum bar. Signed slots fill from the left; a marker sits after
 * slot {threshold}, so "filled past the line" means authorized.
 */
export function QuorumMeter({ slots, threshold }: { slots: QuorumSlot[]; threshold: number }) {
  const sorted = [...slots].sort((a, b) => order[a.status] - order[b.status])
  const approved = slots.filter((s) => s.status === 'APPROVED').length
  const reached = approved >= threshold
  const total = slots.length
  const cols = { gridTemplateColumns: `repeat(${total}, minmax(0, 1fr))` }
  return (
    <div>
      <p className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
        <span className="text-[44px] font-semibold leading-none tracking-[-0.03em] text-ink tabular">
          {approved}
          <span className="text-[26px] font-normal text-faint"> / {total}</span>
        </span>
        <span className={`text-[15px] ${reached ? 'text-accent' : 'text-warn'}`}>
          {reached ? `signatures — threshold of ${threshold} met` : `signatures — ${threshold - approved} more needed`}
        </span>
      </p>

      <div className="relative mt-6" role="img" aria-label={`${approved} of ${total} signatures; threshold ${threshold}; ${reached ? 'met' : 'not met'}`}>
        <div className="grid gap-1" style={cols}>
          {sorted.map((s) => (
            <div key={s.peerId} className={`h-1.5 rounded-full transition-colors duration-300 ${fill[s.status]}`} />
          ))}
        </div>
        <div
          className="pointer-events-none absolute -top-2 -bottom-2 w-px bg-ink"
          style={{ left: `calc(${(threshold / total) * 100}% - 2px)` }}
          aria-hidden
        />
      </div>

      <div className="mt-3 grid gap-1" style={cols}>
        {sorted.map((s) => (
          <div key={s.peerId} className="min-w-0">
            <div className="truncate font-mono text-[13px] text-ink">{s.peerId}</div>
            <div className={`truncate text-[12.5px] ${statusText[s.status]}`}>{titleCase(s.status)}</div>
          </div>
        ))}
      </div>
    </div>
  )
}
