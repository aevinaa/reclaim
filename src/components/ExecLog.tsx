import { useEffect, useRef } from 'react'
import type { ReactNode } from 'react'
import { fmtTime } from '../lib/format'
import type { EventSeverity, LogEntry } from '../types'

const level: Record<EventSeverity, { label: string; cls: string }> = {
  INFO: { label: 'INFO', cls: 'text-faint' },
  SUCCESS: { label: 'OK', cls: 'text-accent' },
  WARNING: { label: 'WARN', cls: 'text-warn' },
  CRITICAL: { label: 'CRIT', cls: 'text-crit' },
}

/**
 * Execution log for the simulation workbench. Reads top-down in the order
 * events were emitted, with line numbers, a level column and the event type,
 * and follows new lines as they arrive.
 */
export function ExecLog({ entries, empty, maxHeight = '24rem', tag }: { entries: LogEntry[]; empty: ReactNode; maxHeight?: string; tag?: (e: LogEntry) => ReactNode }) {
  const ref = useRef<HTMLOListElement>(null)
  useEffect(() => {
    const el = ref.current
    if (el) el.scrollTop = el.scrollHeight
  }, [entries.length])

  if (entries.length === 0) {
    return <p className="border-y border-line py-6 font-mono text-[13px] text-faint">{empty}</p>
  }
  return (
    <ol ref={ref} className="overflow-y-auto border-y border-line bg-canvas py-1" style={{ maxHeight }} aria-live="polite">
      {entries.map((e, i) => {
        const lv = level[e.severity]
        return (
          <li key={e.id} className="fade-in grid grid-cols-[2.5rem_4.5rem_2.75rem_minmax(0,1fr)] gap-x-3 px-2 py-1.5 hover:bg-surface/60">
            <span className="text-right font-mono text-[12px] text-faint/70 tabular">{String(i + 1).padStart(3, '0')}</span>
            <span className="font-mono text-[12.5px] text-muted tabular">{fmtTime(e.at)}</span>
            <span className={`font-mono text-[12px] font-medium ${lv.cls}`}>{lv.label}</span>
            <span className="min-w-0">
              <span className="block font-mono text-[11.5px] tracking-[0.04em] text-faint">
                {e.type}
                {e.actor && <span> · {e.actor}</span>}
                {tag?.(e)}
              </span>
              <span className="block text-[14px] leading-snug text-ink">{e.message}</span>
            </span>
          </li>
        )
      })}
    </ol>
  )
}
