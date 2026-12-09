import type { ReactNode } from 'react'
import { toneText } from '../lib/status'
import type { Tone } from '../types'

interface MetricProps {
  label: ReactNode
  value: ReactNode
  sub?: ReactNode
  tone?: Tone
  index?: string
  size?: 'md' | 'lg' | 'xl'
  className?: string
}

const sizes = {
  md: 'text-[24px]',
  lg: 'text-[32px]',
  xl: 'text-[56px]',
}

/** A ledger entry: numbered mono label, display-face value, quiet context line. */
export function Metric({ label, value, sub, tone, index, size = 'md', className = '' }: MetricProps) {
  return (
    <div className={`min-w-0 ${className}`}>
      <dt className="eyebrow text-faint">
        {index && <span className="mr-2 text-accent">{index}</span>}
        {label}
      </dt>
      <dd className={`display mt-2.5 tabular ${sizes[size]} ${tone ? toneText[tone] : 'text-ink'}`}>{value}</dd>
      {sub && <dd className="mt-2 text-[14px] leading-snug text-muted">{sub}</dd>}
    </div>
  )
}

/** A row of figures separated by hairlines. */
export function MetricStrip({ children, className = '' }: { children: ReactNode; className?: string }) {
  return (
    <dl className={`grid grid-cols-2 gap-x-8 gap-y-6 md:flex md:gap-0 md:divide-x md:divide-line [&>*]:md:px-8 [&>*:first-child]:md:pl-0 ${className}`}>
      {children}
    </dl>
  )
}
