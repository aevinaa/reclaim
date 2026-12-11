import { Suspense, useState } from 'react'
import { NavLink, Outlet } from 'react-router-dom'
import { FlaskConical, LogOut, Menu, ServerCrash, X } from 'lucide-react'
import { STALE_MS, useLive } from '../api/Live'
import { useSession } from '../api/Session'
import { Dot } from './ui'

export const NAV = [
  { to: '/', label: 'Overview' },
  { to: '/network', label: 'Peer Network' },
  { to: '/incidents', label: 'Incidents' },
  { to: '/recovery', label: 'Recovery' },
  { to: '/security', label: 'Security' },
  { to: '/lab', label: 'Lab' },
] as const

export function Logo() {
  return (
    <span className="flex items-center gap-3">
      <svg viewBox="0 0 32 26" className="h-6 w-7" aria-hidden>
        <path d="M2 25 L16 1 L24 1 L10 25 Z" fill="#e0444f" />
        <path d="M12 25 L24 5 L30 5 L18 25 Z" fill="#8f1f2b" />
      </svg>
      <span className="text-[17px] font-semibold tracking-[0.08em] text-ink">RECLAIM</span>
    </span>
  )
}

function navClass({ isActive }: { isActive: boolean }) {
  return `rounded-full px-3.5 py-1.5 text-[14px] font-medium transition-colors duration-200 ${
    isActive ? 'bg-crimson/[0.18] text-[#ffd9db] ring-1 ring-inset ring-crimson/35' : 'text-muted hover:text-ink'
  }`
}

function StreamIndicator() {
  const { stream, fetchedAt, now, error } = useLive()
  const stale = !fetchedAt || now - fetchedAt > STALE_MS
  const tone = error || stale ? 'crimson' : stream === 'live' ? 'ok' : 'warn'
  const label = error ? 'Gateway unreachable' : stale ? 'STALE' : stream === 'live' ? 'Live' : 'Polling'
  return (
    <span className="hidden items-center gap-2 rounded-full px-3 py-1.5 text-[13px] text-muted ring-1 ring-inset ring-line sm:flex" title="Server-sent events from /api/v2/events; polling every 3 s when the stream is down">
      <Dot tone={tone} pulse={tone === 'ok'} />
      {label}
    </span>
  )
}

function OperatorMenu() {
  const { session, logout } = useSession()
  if (!session) return null
  return (
    <span className="flex items-center gap-2">
      <span className="hidden text-right text-[13px] leading-tight md:block">
        <span className="block text-ink">{session.display_name || session.operator_id}</span>
        <span className="block text-faint">{session.roles.join(', ')}</span>
      </span>
      <button type="button" onClick={() => void logout()} className="flex h-9 w-9 items-center justify-center rounded-full text-muted hover:bg-white/[0.06] hover:text-ink" aria-label="Log out" title="Log out">
        <LogOut className="h-[18px] w-[18px]" />
      </button>
    </span>
  )
}

function Banners() {
  const { state, error, fetchedAt, refresh } = useLive()
  return (
    <>
      {state?.lab_mode && (
        <div role="status" className="border-b border-violet/30 bg-violet/[0.12] px-5 py-2 text-[13.5px] text-[#e3dcff]">
          <div className="mx-auto flex max-w-[1240px] items-center gap-2">
            <FlaskConical className="h-4 w-4" aria-hidden />
            LAB MODE — simulations are enabled. Simulated effects are marked SIMULATED everywhere. Do not run lab mode where it matters.
          </div>
        </div>
      )}
      {error && (
        <div role="alert" className="border-b border-crimson/30 bg-crimson/[0.1] px-5 py-2.5 text-[14px] text-[#ffd9db]">
          <div className="mx-auto flex max-w-[1240px] flex-wrap items-center gap-x-3 gap-y-1">
            <ServerCrash className="h-4 w-4" aria-hidden />
            <span>
              Backend unreachable ({error}).{' '}
              {fetchedAt ? `Data on screen is STALE — last received ${new Date(fetchedAt).toLocaleTimeString()}.` : 'No data received yet.'} Actions that depend on current state are disabled.
            </span>
            <button type="button" onClick={refresh} className="ml-auto underline underline-offset-4">
              Retry now
            </button>
          </div>
        </div>
      )}
    </>
  )
}

export function Layout() {
  const [open, setOpen] = useState(false)
  return (
    <div className="min-h-screen">
      <header className="sticky top-0 z-40 border-b border-line bg-[#0e0d0f]/80 backdrop-blur-xl">
        <div className="mx-auto flex h-16 max-w-[1240px] items-center gap-6 px-5">
          <NavLink to="/" aria-label="RECLAIM overview">
            <Logo />
          </NavLink>
          <nav className="hidden flex-1 items-center gap-1 lg:flex" aria-label="Main">
            {NAV.map((n) => (
              <NavLink key={n.to} to={n.to} end={n.to === '/'} className={navClass}>
                {n.label}
              </NavLink>
            ))}
          </nav>
          <div className="ml-auto flex items-center gap-2">
            <StreamIndicator />
            <OperatorMenu />
            <button type="button" className="flex h-9 w-9 items-center justify-center rounded-full text-muted hover:bg-white/[0.06] lg:hidden" aria-label="Menu" aria-expanded={open} onClick={() => setOpen((o) => !o)}>
              {open ? <X className="h-5 w-5" /> : <Menu className="h-5 w-5" />}
            </button>
          </div>
        </div>
        {open && (
          <nav className="border-t border-line px-5 py-3 lg:hidden" aria-label="Main">
            <div className="flex flex-wrap gap-1">
              {NAV.map((n) => (
                <NavLink key={n.to} to={n.to} end={n.to === '/'} className={navClass} onClick={() => setOpen(false)}>
                  {n.label}
                </NavLink>
              ))}
            </div>
          </nav>
        )}
      </header>
      <Banners />
      <main className="mx-auto max-w-[1240px] px-5 pb-24 pt-10">
        <Suspense fallback={<Loading />}>
          <Outlet />
        </Suspense>
      </main>
    </div>
  )
}

export function Loading({ what = 'Loading' }: { what?: string }) {
  return (
    <p role="status" className="py-16 text-center text-[14px] text-muted">
      {what}…
    </p>
  )
}
