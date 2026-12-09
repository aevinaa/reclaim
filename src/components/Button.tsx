import { useLayoutEffect, useRef, useState } from 'react'
import type { ButtonHTMLAttributes, ReactNode, SelectHTMLAttributes } from 'react'
import { Link } from 'react-router-dom'
import type { LinkProps } from 'react-router-dom'
import { ArrowRight, ChevronDown } from 'lucide-react'

/*
 * RECLAIM controls. Every button in the app comes from here so that
 * primary and secondary actions share one shape, one set of sizes and one
 * motion vocabulary:
 *
 *   primary   — teal-tinted glass. One per view, for the action that changes
 *               something (Run simulation, Review incidents).
 *   secondary — clear glass. Navigation and reversible actions.
 *
 * Sizes are fixed heights so buttons line up with selects and search fields.
 */

type Variant = 'primary' | 'secondary'
type Size = 'sm' | 'md'

const base =
  'inline-flex select-none items-center justify-center gap-2 whitespace-nowrap rounded-full font-medium tracking-[-0.01em]'
const sizes: Record<Size, string> = {
  sm: 'h-10 px-4 text-[13.5px]',
  md: 'h-11 px-5 text-[15px]',
}
const variants: Record<Variant, string> = {
  primary: 'glass-primary',
  secondary: 'glass',
}

export function buttonClass(variant: Variant = 'secondary', size: Size = 'md', extra = '') {
  return `${base} ${sizes[size]} ${variants[variant]} ${extra}`
}

interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: Variant
  size?: Size
}

export function Button({ variant = 'secondary', size = 'md', className = '', type = 'button', ...rest }: ButtonProps) {
  return <button type={type} className={buttonClass(variant, size, className)} {...rest} />
}

interface ButtonLinkProps extends LinkProps {
  variant?: Variant
  size?: Size
  /** Trailing arrow that nudges forward on hover. */
  arrow?: boolean
}

export function ButtonLink({ variant = 'secondary', size = 'md', arrow = false, className = '', children, ...rest }: ButtonLinkProps) {
  return (
    <Link className={buttonClass(variant, size, `group ${className}`)} {...rest}>
      {children}
      {arrow && (
        <ArrowRight
          className="-mr-0.5 h-3.5 w-3.5 transition-transform duration-[var(--dur-state)] ease-[var(--ease-out)] group-hover:translate-x-0.5"
          aria-hidden
        />
      )}
    </Link>
  )
}

interface IconButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  /** Accessible name — required because the button shows only an icon. */
  label: string
  size?: 'sm' | 'md'
  children: ReactNode
}

/** Round glass button for icon-only actions (close, menu). */
export function IconButton({ label, size = 'md', className = '', type = 'button', children, ...rest }: IconButtonProps) {
  return (
    <button
      type={type}
      aria-label={label}
      className={`glass inline-flex shrink-0 items-center justify-center rounded-full text-muted hover:text-ink ${
        size === 'sm' ? 'h-8 w-8' : 'h-9 w-9'
      } ${className}`}
      {...rest}
    >
      {children}
    </button>
  )
}

interface SegmentedProps<T extends string> {
  label: string
  options: readonly { value: T; label: string }[]
  value: T
  onChange: (value: T) => void
  className?: string
}

/**
 * Segmented control: a glass track with a lighter thumb that slides to the
 * selected option. Each option is a real button with aria-pressed.
 */
export function SegmentedControl<T extends string>({ label, options, value, onChange, className = '' }: SegmentedProps<T>) {
  const track = useRef<HTMLDivElement>(null)
  const [thumb, setThumb] = useState<{ x: number; w: number } | null>(null)

  useLayoutEffect(() => {
    const el = track.current
    if (!el) return
    const measure = () => {
      const active = el.querySelector<HTMLButtonElement>('button[aria-pressed="true"]')
      if (active) setThumb({ x: active.offsetLeft, w: active.offsetWidth })
    }
    measure()
    const ro = new ResizeObserver(measure)
    ro.observe(el)
    return () => ro.disconnect()
  }, [value])

  return (
    <div
      ref={track}
      role="group"
      aria-label={label}
      className={`relative inline-flex h-10 items-center rounded-full border border-white/[0.09] bg-white/[0.04] p-1 shadow-[inset_0_1px_2px_rgb(0_0_0/0.35)] backdrop-blur-xl ${className}`}
    >
      {thumb && (
        <span
          aria-hidden
          className="glass pointer-events-none absolute bottom-1 top-1 rounded-full transition-[left,width] duration-[var(--dur-state)] ease-[var(--ease-out)]"
          style={{ left: thumb.x, width: thumb.w }}
        />
      )}
      {options.map((o) => {
        const on = o.value === value
        return (
          <button
            key={o.value}
            type="button"
            aria-pressed={on}
            onClick={() => onChange(o.value)}
            className={`relative z-10 h-8 rounded-full px-3.5 text-[13.5px] font-medium transition-colors duration-[var(--dur-control)] active:scale-[0.97] ${
              on ? 'text-ink' : 'text-muted hover:text-ink'
            }`}
          >
            {o.label}
          </button>
        )
      })}
    </div>
  )
}

/** Native select dressed as a secondary glass control, with its own chevron. */
export function GlassSelect({ className = '', size = 'sm', children, ...rest }: Omit<SelectHTMLAttributes<HTMLSelectElement>, 'size'> & { size?: 'sm' | 'md' }) {
  return (
    <span className={`relative inline-flex ${className}`}>
      <select
        className={`glass w-full appearance-none rounded-full pl-4 pr-10 font-medium [&>option]:bg-[#152029] [&>option]:text-ink ${size === 'md' ? 'h-11 text-[14.5px]' : 'h-10 text-[13.5px]'}`}
        {...rest}
      >
        {children}
      </select>
      <ChevronDown className="pointer-events-none absolute right-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-muted" aria-hidden />
    </span>
  )
}
