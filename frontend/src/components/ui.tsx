import type { ButtonHTMLAttributes, ReactNode } from 'react'
import { AlertTriangle, CheckCircle2, Loader2, X } from 'lucide-react'
import type { Tone } from '../lib/events'
import type { OperationOutcome } from '../api/useOperation'

/* ── Page structure ─────────────────────────────────────────────────── */

export function PageHeader({ eyebrow, title, description, aside }: { eyebrow: string; title: ReactNode; description?: ReactNode; aside?: ReactNode }) {
  return (
    <header className="fade-in flex flex-col gap-6 pb-10 pt-12 sm:pt-16 lg:flex-row lg:items-end lg:justify-between">
      <div className="max-w-3xl">
        <p className="eyebrow">{eyebrow}</p>
        <h1 className="display mt-3 text-[34px] text-ink sm:text-[44px]">{title}</h1>
        {description && <p className="mt-4 max-w-2xl text-[16px] leading-relaxed text-muted">{description}</p>}
      </div>
      {aside && <div className="shrink-0">{aside}</div>}
    </header>
  )
}

export function Panel({ title, description, actions, children, className = '', bodyClassName = '' }: { title?: ReactNode; description?: ReactNode; actions?: ReactNode; children: ReactNode; className?: string; bodyClassName?: string }) {
  return (
    <section className={`glass-panel fade-in ${className}`}>
      {(title || actions) && (
        <div className="flex flex-wrap items-start justify-between gap-3 px-5 pt-5 sm:px-6">
          <div>
            {title && <h2 className="text-[17px] font-medium tracking-[-0.01em] text-ink">{title}</h2>}
            {description && <p className="mt-1 text-[13.5px] text-muted">{description}</p>}
          </div>
          {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
        </div>
      )}
      <div className={`px-5 pb-5 pt-4 sm:px-6 ${bodyClassName}`}>{children}</div>
    </section>
  )
}

/* ── Controls ───────────────────────────────────────────────────────── */

type Variant = 'primary' | 'secondary' | 'ghost' | 'danger'

interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: Variant
  size?: 'sm' | 'md'
  busy?: boolean
  icon?: ReactNode
}

const variantClass: Record<Variant, string> = {
  primary:
    'bg-crimson text-white shadow-[inset_0_1px_0_rgb(255_255_255/0.2),0_10px_30px_-12px_rgb(224_68_79/0.7)] hover:bg-[#e85560] active:bg-[#c93a45]',
  secondary: 'border border-line-strong bg-white/[0.03] text-ink hover:border-white/25 hover:bg-white/[0.06] active:bg-white/[0.02]',
  ghost: 'text-muted hover:bg-white/[0.05] hover:text-ink',
  danger: 'border border-crimson/40 bg-crimson/[0.08] text-crimson-soft hover:border-crimson/70 hover:bg-crimson/[0.14]',
}

export function Button({ variant = 'secondary', size = 'md', busy, icon, children, className = '', disabled, type = 'button', ...rest }: ButtonProps) {
  return (
    <button
      type={type}
      disabled={disabled || busy}
      className={`inline-flex select-none items-center justify-center gap-2 whitespace-nowrap rounded-lg font-medium transition-[background-color,border-color,color,transform,box-shadow] duration-200 active:scale-[0.98] disabled:opacity-45 disabled:active:scale-100 ${
        size === 'sm' ? 'h-9 px-3.5 text-[13.5px]' : 'h-11 px-5 text-[14.5px]'
      } ${variantClass[variant]} ${className}`}
      {...rest}
    >
      {busy ? <Loader2 className="h-4 w-4 spin" aria-hidden /> : icon}
      {children}
    </button>
  )
}

/* ── Status ─────────────────────────────────────────────────────────── */

const toneClass: Record<Tone, string> = {
  crimson: 'bg-crimson/[0.14] text-crimson-soft ring-crimson/25',
  warn: 'bg-warn/[0.12] text-warn ring-warn/25',
  ok: 'bg-ok/[0.12] text-ok ring-ok/25',
  violet: 'bg-violet/[0.14] text-violet ring-violet/25',
  neutral: 'bg-white/[0.06] text-muted ring-white/10',
}

export function Badge({ tone = 'neutral', children, className = '' }: { tone?: Tone; children: ReactNode; className?: string }) {
  return (
    <span className={`inline-flex items-center gap-1.5 whitespace-nowrap rounded-md px-2 py-0.5 text-[12.5px] font-medium ring-1 ring-inset ${toneClass[tone]} ${className}`}>
      {children}
    </span>
  )
}

export function Dot({ tone = 'neutral', pulse = false }: { tone?: Tone; pulse?: boolean }) {
  const c = { crimson: 'bg-crimson', warn: 'bg-warn', ok: 'bg-ok', violet: 'bg-violet', neutral: 'bg-faint' }[tone]
  return <span aria-hidden className={`inline-block h-2 w-2 shrink-0 rounded-full ${c} ${pulse ? 'pulse-soft' : ''}`} />
}

/** Tone for backend status strings that appear across pages. */
export function statusTone(status: string | null | undefined): Tone {
  switch (status) {
    case 'VERIFIED':
    case 'ELIGIBLE':
    case 'HEALTHY':
    case 'ONLINE':
    case 'SECURE':
    case 'ACTIVE':
    case 'AUTHORIZED':
    case 'KNOWN_GOOD':
    case 'VALID':
    case 'LIVE':
      return 'ok'
    case 'VOTING':
    case 'PROPOSED':
    case 'APPROVED':
    case 'DECLARED':
      return 'violet'
    case 'DEGRADED':
    case 'SAFE_MODE':
    case 'OFFLINE':
    case 'UNREACHABLE':
    case 'SUSPECT':
    case 'EXPIRED':
    case 'WITNESS_QUORUM_LOST':
    case 'UNVERIFIED':
      return 'warn'
    case 'COMPROMISED':
    case 'QUARANTINED':
    case 'REVOKED':
    case 'EQUIVOCATION':
    case 'FAILED':
    case 'INVALID':
    case 'REJECTED':
    case 'ISSUER_LOST':
      return 'crimson'
    default:
      return 'neutral'
  }
}

/* ── Data display ───────────────────────────────────────────────────── */

export function KeyValue({ rows, className = '' }: { rows: [ReactNode, ReactNode][]; className?: string }) {
  return (
    <dl className={`divide-y divide-line ${className}`}>
      {rows.map(([k, v], i) => (
        <div key={i} className="grid grid-cols-[minmax(0,9.5rem)_minmax(0,1fr)] gap-4 py-2.5 text-[14px]">
          <dt className="text-muted">{k}</dt>
          <dd className="min-w-0 break-words text-ink">{v}</dd>
        </div>
      ))}
    </dl>
  )
}

export function Stat({ value, label, hint }: { value: ReactNode; label: ReactNode; hint?: ReactNode }) {
  return (
    <div>
      <div className="text-[34px] font-light tracking-[-0.03em] text-ink">{value}</div>
      <div className="mt-1 text-[14px] text-muted">{label}</div>
      {hint && <div className="mt-0.5 text-[12.5px] text-faint">{hint}</div>}
    </div>
  )
}

export function Empty({ children }: { children: ReactNode }) {
  return <p className="rounded-xl border border-dashed border-line px-5 py-8 text-center text-[14px] text-muted">{children}</p>
}

/** The backend's answer to the last operation: its message on success, status and error on failure. */
export function Outcome({ outcome, onDismiss }: { outcome: OperationOutcome | null; onDismiss?: () => void }) {
  if (!outcome) return null
  return (
    <div
      role="status"
      className={`fade-in flex items-start gap-3 rounded-xl px-4 py-3 text-[14px] ring-1 ring-inset ${
        outcome.ok ? 'bg-ok/[0.07] ring-ok/20' : 'bg-crimson/[0.08] ring-crimson/25'
      }`}
    >
      {outcome.ok ? <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-ok" aria-hidden /> : <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-crimson-soft" aria-hidden />}
      <div className="min-w-0 flex-1">
        <p className="font-medium text-ink">
          {outcome.title} — {outcome.ok ? 'backend accepted' : 'backend refused'}
        </p>
        <p className="mt-0.5 break-words text-muted">{outcome.detail}</p>
      </div>
      {onDismiss && (
        <button type="button" onClick={onDismiss} aria-label="Dismiss" className="rounded p-1 text-faint hover:text-ink">
          <X className="h-4 w-4" />
        </button>
      )}
    </div>
  )
}

/** A copyable identifier rendered in the tabular figure style. */
export function Code({ children, title }: { children: ReactNode; title?: string }) {
  return (
    <span title={title} className="font-mono text-[13.5px] text-ink">
      {children}
    </span>
  )
}
