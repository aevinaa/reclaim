import type { ReactNode } from 'react'
import { fmtOffset, fmtTime } from '../lib/format'
import type { StageState } from '../types'

export interface TimelineItem {
  id: string
  title: ReactNode
  description?: ReactNode
  at?: string
  state: StageState
  meta?: ReactNode
}

const stateLabel: Record<StageState, string> = {
  complete: 'Complete',
  active: 'In progress',
  pending: 'Pending',
  failed: 'Failed',
}

function Marker({ state }: { state: StageState }) {
  if (state === 'active') {
    return (
      <span className="flex h-[13px] w-[13px] items-center justify-center border border-warn bg-canvas">
        <span className="h-[5px] w-[5px] bg-warn" />
      </span>
    )
  }
  const cls = state === 'complete' ? 'bg-accent' : state === 'failed' ? 'bg-crit' : 'border border-line-strong bg-canvas'
  return <span className={`h-[7px] w-[7px] ${cls}`} />
}

interface TimelineProps {
  items: TimelineItem[]
  /** Show elapsed time from this timestamp (e.g. T+0:18) under each time. */
  origin?: string
  numbered?: boolean
  size?: 'lg' | 'sm'
}

/**
 * Ledger-style timeline: a time gutter on the left (UTC, plus elapsed time
 * from the origin), a continuous rail, and the stage on the right. The rail
 * turns from accent to neutral where completed work ends.
 */
export function Timeline({ items, origin, numbered, size = 'sm' }: TimelineProps) {
  const lg = size === 'lg'
  return (
    <ol>
      {items.map((item, i) => {
        const last = i === items.length - 1
        const railDone = item.state === 'complete' && !last && items[i + 1].state !== 'pending'
        return (
          <li key={item.id} className={`grid gap-x-4 ${lg ? 'grid-cols-[4.75rem_15px_minmax(0,1fr)] sm:gap-x-5' : 'grid-cols-[4.25rem_15px_minmax(0,1fr)]'}`}>
            <div className="pt-px text-right">
              {item.at && <time className="block font-mono text-[13px] text-muted tabular">{fmtTime(item.at)}</time>}
              {item.at && origin && <span className="block font-mono text-[12px] text-faint tabular">{fmtOffset(origin, item.at)}</span>}
            </div>
            <div className="flex flex-col items-center">
              <span className="flex h-[22px] items-center">
                <Marker state={item.state} />
              </span>
              {!last && <span className={`w-px flex-1 ${railDone ? 'bg-accent/50' : 'bg-line-strong'}`} aria-hidden />}
            </div>
            <div className={`min-w-0 ${last ? '' : lg ? 'pb-8' : 'pb-5'}`}>
              <h3
                className={`flex flex-wrap items-baseline gap-x-2.5 leading-[22px] ${lg ? 'text-[16px]' : 'text-[14.5px]'} font-medium ${
                  item.state === 'pending' ? 'text-muted' : 'text-ink'
                }`}
              >
                {numbered && <span className="font-mono text-[12.5px] font-normal text-faint">{String(i + 1).padStart(2, '0')}</span>}
                <span>{item.title}</span>
                {item.state === 'active' && <span className="text-[13px] font-normal text-warn">In progress</span>}
                <span className="sr-only"> — {stateLabel[item.state]}</span>
              </h3>
              {item.description && <div className={`mt-1 text-muted ${lg ? 'text-[15px]' : 'text-[13.5px]'}`}>{item.description}</div>}
              {item.meta && <div className="mt-2">{item.meta}</div>}
            </div>
          </li>
        )
      })}
    </ol>
  )
}
