import type { ReactNode } from 'react'
import { useLocation } from 'react-router-dom'
import { ButtonLink } from './Button'
import { DATA_SOURCE } from '../data/mockData'
import { fmtDate, fmtTime } from '../lib/format'
import { navRoutes, routeFor } from '../routes'
import { toneDot, toneText } from '../lib/status'
import type { Tone } from '../types'

/*
 * Layout primitives. Structure comes from type, space and tone. Surfaces are
 * used sparingly: rounded diagram stages, and one elevated inspection surface
 * per page. Glass is reserved for controls (see the `glass` utility).
 */

/** Retained for compatibility; RECLAIM no longer draws crop marks. */
export function CropMarks(_: { className?: string }) {
  return null
}

/** A compact key/value record. Quiet: no frame, just a tinted ground. */
export function TitleBlock({ heading, rows, className = '' }: { heading?: string; rows: [string, ReactNode][]; className?: string }) {
  return (
    <div className={`rounded-2xl bg-white/[0.035] px-5 py-4 ${className}`}>
      {heading && <div className="eyebrow pb-2 text-faint">{heading}</div>}
      <dl className="space-y-1.5 text-[13.5px]">
        {rows.map(([k, v]) => (
          <div key={k} className="grid grid-cols-[6.5rem_minmax(0,1fr)] gap-3">
            <dt className="text-faint">{k}</dt>
            <dd className="min-w-0 truncate font-mono text-ink">{v}</dd>
          </div>
        ))}
      </dl>
    </div>
  )
}

interface MastheadProps {
  kicker?: ReactNode
  tone?: Tone
  title: ReactNode
  lede?: ReactNode
  aside?: ReactNode
  size?: 'xl' | 'lg'
  children?: ReactNode
}

/** Quiet running line: where you are, and that the data is a mock snapshot. */
export function SheetStrip() {
  const { pathname } = useLocation()
  const route = routeFor(pathname)
  const sheet = String(navRoutes.indexOf(route) + 1).padStart(2, '0')
  return (
    <div className="flex flex-wrap items-center justify-between gap-x-6 gap-y-1 text-[12.5px] text-faint">
      <span>
        <span className="font-mono">{sheet}</span> <span className="text-line-strong">/</span> {route.label}
      </span>
      <span>
        <MockNotice />
      </span>
    </div>
  )
}

/** Page opening: a small eyebrow, a large heading, a calm lede. */
export function Masthead({ kicker, tone, title, lede, aside, size = 'xl', children }: MastheadProps) {
  return (
    <header className="min-w-0">
      <SheetStrip />
      <div className={`grid gap-x-20 gap-y-12 pt-14 ${aside ? 'xl:grid-cols-[minmax(0,1fr)_auto]' : ''}`}>
        <div className="min-w-0">
          {kicker && (
            <p className={`flex items-center gap-2.5 text-[14px] font-medium ${tone ? toneText[tone] : 'text-muted'}`}>
              {tone && <span className={`h-2 w-2 rounded-full ${toneDot[tone]}`} aria-hidden />}
              {kicker}
            </p>
          )}
          <h2
            className={`display mt-4 text-ink ${
              size === 'xl' ? 'text-[46px] sm:text-[68px] xl:text-[80px]' : 'text-[40px] sm:text-[56px] xl:text-[64px]'
            }`}
          >
            {title}
          </h2>
          {lede && <div className="mt-7 max-w-[38rem] text-[19px] leading-[1.55] tracking-[-0.012em] text-muted">{lede}</div>}
          {children}
        </div>
        {aside && <div className="min-w-0 xl:pt-10">{aside}</div>}
      </div>
    </header>
  )
}

interface SectionProps {
  index?: string
  title?: ReactNode
  description?: ReactNode
  action?: ReactNode
  children: ReactNode
  className?: string
  id?: string
}

/** Section: small numeral, a confident title, a quiet description. No rule. */
export function Section({ index, title, description, action, children, className = '', id }: SectionProps) {
  return (
    <section id={id} className={`min-w-0 ${className}`}>
      {(title || action) && (
        <header className="mb-7 flex flex-wrap items-end justify-between gap-x-6 gap-y-3">
          <div className="min-w-0">
            {index && <span className="font-mono text-[13px] font-medium text-accent">{index}</span>}
            {title && <h2 className="mt-1 text-[28px] font-semibold leading-tight tracking-[-0.03em] text-ink">{title}</h2>}
            {description && <p className="mt-1.5 text-[15px] leading-snug text-muted">{description}</p>}
          </div>
          {action && <div className="shrink-0">{action}</div>}
        </header>
      )}
      {children}
    </section>
  )
}

interface BlueprintPanelProps {
  children: ReactNode
  label?: string
  caption?: ReactNode
  meta?: ReactNode
  className?: string
  bodyClassName?: string
  /** Kept for compatibility (coordinate rulers were removed). */
  cols?: number
  rows?: number
}

/**
 * A diagram stage: a softly lit, rounded ground with a faint drafting grid.
 * Used behind the schematics; the only place the grid is visible up close.
 */
export function BlueprintPanel({ children, label, caption, meta, className = '', bodyClassName = '' }: BlueprintPanelProps) {
  return (
    <figure className={`relative min-w-0 overflow-hidden rounded-[28px] blueprint ring-1 ring-white/[0.06] ${className}`}>
      <div className={`relative min-w-0 ${bodyClassName}`}>{children}</div>
      {(label || caption || meta) && (
        <figcaption className="flex flex-wrap items-baseline justify-between gap-x-6 gap-y-1 px-6 pb-5 pt-1">
          <span className="text-[13px] text-muted">
            {label && <span className="mr-2 font-medium text-ink">{label}</span>}
            {caption}
          </span>
          {meta && <span className="text-[12.5px] text-faint">{meta}</span>}
        </figcaption>
      )}
    </figure>
  )
}

/**
 * The inspection surface: a quiet, elevated layer that belongs to the page.
 * Its header is a single row of label/value pairs — no cells, no cream.
 */
export function PaperSheet({ header, children, className = '', bodyClassName = '' }: { header?: [string, ReactNode][]; children: ReactNode; className?: string; bodyClassName?: string }) {
  return (
    <div className={`dossier elevated relative overflow-hidden rounded-[24px] ring-1 ring-white/[0.07] backdrop-blur-xl ${className}`}>
      {header && (
        <dl className="flex flex-wrap gap-x-7 gap-y-2 border-b border-line px-6 py-4 text-[12.5px]">
          {header.map(([k, v], i) => (
            <div key={k} className="min-w-0">
              <dt className={i === 0 ? 'font-semibold text-accent' : 'text-faint'}>{k}</dt>
              <dd className="mt-0.5 truncate font-mono text-ink">{v}</dd>
            </div>
          ))}
        </dl>
      )}
      <div className={bodyClassName}>{children}</div>
    </div>
  )
}

interface FigureProps {
  label: string
  caption: ReactNode
  children: ReactNode
  meta?: ReactNode
  className?: string
  bodyClassName?: string
  paper?: boolean
}

/** A figure on a quiet rounded ground with a one-line caption. */
export function Figure({ label, caption, children, meta, className = '', bodyClassName = '', paper = true }: FigureProps) {
  return (
    <figure className={`relative min-w-0 overflow-hidden rounded-[24px] ring-1 ring-white/[0.06] ${paper ? 'bg-white/[0.025]' : ''} ${className}`}>
      <div className={bodyClassName}>{children}</div>
      <figcaption className="flex flex-wrap items-baseline justify-between gap-x-6 gap-y-1 px-6 pb-5 pt-1">
        <span className="text-[13px] text-muted">
          <span className="mr-2 font-medium text-ink">{label}</span>
          {caption}
        </span>
        {meta && <span className="text-[12.5px] text-faint">{meta}</span>}
      </figcaption>
    </figure>
  )
}

/** Label/value rows for detail views. */
export function DetailList({ items, labelWidth = '9.5rem' }: { items: { label: string; value: ReactNode; mono?: boolean }[]; labelWidth?: string }) {
  return (
    <dl className="divide-y divide-line">
      {items.map((item) => (
        <div key={item.label} className="grid gap-4 py-3 text-[14.5px]" style={{ gridTemplateColumns: `minmax(0,${labelWidth}) minmax(0,1fr)` }}>
          <dt className="text-faint">{item.label}</dt>
          <dd className={`min-w-0 break-words text-ink ${item.mono ? 'font-mono text-[13.5px]' : ''}`}>{item.value}</dd>
        </div>
      ))}
    </dl>
  )
}

/** Secondary navigation action: a small glass button with a forward arrow. */
export function ArrowLink({ to, children }: { to: string; children: ReactNode }) {
  return (
    <ButtonLink to={to} size="sm" arrow>
      {children}
    </ButtonLink>
  )
}

/** States plainly that the page shows a fixed mock snapshot, not live data. */
export function MockNotice() {
  return (
    <span>
      Mock data · snapshot {fmtDate(DATA_SOURCE.snapshotAt)}, {fmtTime(DATA_SOURCE.snapshotAt)} UTC · not live
    </span>
  )
}

export function PageLede({ title, children }: { title: ReactNode; children?: ReactNode }) {
  return <Masthead title={title} lede={children} />
}
