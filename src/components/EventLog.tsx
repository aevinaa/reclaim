import type { ReactNode } from 'react'
import { fmtTime } from '../lib/format'
import { eventTone, toneDot } from '../lib/status'
import type { LogEntry } from '../types'

interface EventLogProps {
  events: LogEntry[]
  empty?: ReactNode
  /** Constrain height and scroll internally. */
  maxHeight?: string
  showActor?: boolean
  /** Extra content rendered under a row (e.g. a scenario tag). */
  renderTag?: (e: LogEntry) => ReactNode
}

/**
 * Chronological event list. Only events that carry meaning (success, warning,
 * critical) get a coloured marker; routine INFO events stay quiet.
 */
export function EventLog({ events, empty, maxHeight, showActor = true, renderTag }: EventLogProps) {
  if (events.length === 0) {
    return <p className="py-8 text-[15px] text-muted">{empty ?? 'No events.'}</p>
  }
  return (
    <ol
      className={`divide-y divide-line/70 ${maxHeight ? '-mr-2 overflow-y-auto pr-2' : ''}`}
      style={maxHeight ? { maxHeight } : undefined}
      aria-live="polite"
    >
      {events.map((e) => {
        const tone = eventTone[e.severity]
        return (
          <li key={e.id} className="fade-in grid grid-cols-[4.5rem_minmax(0,1fr)] gap-4 py-3">
            <time className="pt-0.5 font-mono text-[13px] text-faint tabular">{fmtTime(e.at)}</time>
            <div className="min-w-0">
              <p className="flex items-start gap-2 text-[14.5px] leading-snug text-ink">
                <span
                  className={`mt-[8px] h-1.5 w-1.5 shrink-0 rounded-full ${tone === 'neutral' ? 'bg-transparent' : toneDot[tone]}`}
                  aria-hidden
                />
                <span className="sr-only">{e.severity}: </span>
                <span>{e.message}</span>
              </p>
              <p className="mt-1 truncate pl-3.5 font-mono text-[12px] text-faint">
                {e.type}
                {showActor && e.actor && <span> · {e.actor}</span>}
              </p>
              {renderTag?.(e)}
            </div>
          </li>
        )
      })}
    </ol>
  )
}
