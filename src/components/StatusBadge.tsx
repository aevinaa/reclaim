import type { ReactNode } from 'react'
import { toneDot, toneText } from '../lib/status'
import type { Tone } from '../types'

/**
 * Colour is used only for states that matter (healthy, warning, compromised,
 * isolated). Neutral states render as plain text.
 */

/** Square marker + text. tone="neutral" renders quiet, uncoloured text. */
export function StatusText({ tone, children, colorText = false }: { tone: Tone; children: ReactNode; colorText?: boolean }) {
  const quiet = tone === 'neutral'
  return (
    <span className={`inline-flex items-center gap-2 whitespace-nowrap ${colorText && !quiet ? toneText[tone] : quiet ? 'text-muted' : 'text-ink'}`}>
      {!quiet && <span className={`h-1.5 w-1.5 shrink-0 rounded-full ${toneDot[tone]}`} aria-hidden />}
      {children}
    </span>
  )
}

const stampTone: Record<Tone, string> = {
  ok: 'bg-accent/15 text-accent',
  warn: 'bg-warn/15 text-warn',
  crit: 'bg-crit/15 text-crit',
  info: 'bg-info/15 text-info',
  neutral: 'bg-white/[0.07] text-muted',
}

/** Verdict pill: a soft tinted capsule. Reserved for verdicts and the Demo tag. */
export function StatusBadge({ tone, children, className = '' }: { tone: Tone; children: ReactNode; dot?: boolean; className?: string }) {
  return (
    <span className={`inline-flex items-center whitespace-nowrap rounded-full px-2.5 py-0.5 text-[11.5px] font-semibold tracking-[0.02em] ${stampTone[tone]} ${className}`}>
      {children}
    </span>
  )
}
export const Stamp = StatusBadge
