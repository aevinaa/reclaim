import { Suspense, useState } from 'react'
import { NavLink, Outlet } from 'react-router-dom'
import { LogOut, Menu, ServerCrash, X } from 'lucide-react'
import { STALE_MS, useLive } from '../api/Live'
import { useSession } from '../api/Session'
import { Dot } from './ui'

export const NAV = [
  { to: '/', label: 'Overview', sub: 'Overview' },
  { to: '/network', label: 'Network', sub: 'Network' },
  { to: '/incidents', label: 'Incidents', sub: 'Incidents' },
  { to: '/recovery', label: 'Recovery', sub: 'Recovery' },
  { to: '/lab', label: 'Simulation', sub: 'Simulation' },
  { to: '/security', label: 'Audit', sub: 'Audit' },
] as const

export function Logo() {
  return (
    <span className="rc-logo" aria-label="RECLAIM">
      <svg viewBox="0 0 150 54" role="img" aria-hidden="true">
        <defs>
          <linearGradient id="rc-logo-grad" x1="0" y1="0" x2="1" y2="1">
            <stop offset="0" stopColor="#8b75ff" />
            <stop offset=".48" stopColor="#20e7df" />
            <stop offset="1" stopColor="#3678c8" />
          </linearGradient>
        </defs>
        <g fill="none" stroke="url(#rc-logo-grad)" strokeWidth=".8" opacity=".9">
          <ellipse cx="48" cy="27" rx="43" ry="17" transform="rotate(-13 48 27)" />
          <ellipse cx="48" cy="27" rx="43" ry="11" transform="rotate(17 48 27)" />
          <ellipse cx="48" cy="27" rx="31" ry="22" transform="rotate(55 48 27)" />
          <path d="M5 28 Q45 -2 91 18 M7 34 Q50 7 91 30 M11 17 Q46 48 91 37 M17 9 Q55 49 83 43 M3 25 L93 25 M13 42 L80 8" />
        </g>
        <text x="8" y="31" fill="#a7a0ff" fontSize="14" fontFamily="Orbitron, sans-serif" letterSpacing="1.5">RECLAIM</text>
      </svg>
    </span>
  )
}

function navClass({ isActive }: { isActive: boolean }) {
  return `rc-nav-item ${isActive ? 'active' : ''}`
}

function StreamIndicator() {
  const { stream, fetchedAt, now, error } = useLive()
  const stale = !fetchedAt || now - fetchedAt > STALE_MS
  const tone = error || stale ? 'crimson' : stream === 'live' ? 'ok' : 'warn'
  const label = error ? 'Gateway unreachable' : stale ? 'STALE' : stream === 'live' ? 'Live' : 'Polling'
  return (
    <span className={`rc-stream ${error || stale ? 'is-stale' : ''}`} title="Server-sent events from /api/v2/events; polling every 3 s when the stream is down">
      <Dot tone={tone} pulse={tone === 'ok'} />
      {label}
    </span>
  )
}

function OperatorMenu() {
  const { session, logout } = useSession()
  if (!session) return <NavLink to="/login" className="rc-login">Login<span aria-hidden="true">Login</span></NavLink>
  return (
    <span className="rc-operator">
      <span className="rc-operator-copy">
        <span>{session.display_name || session.operator_id}</span>
        <small>{session.roles.join(', ')}</small>
      </span>
      <button type="button" onClick={() => void logout()} className="rc-logout" aria-label="Log out" title="Log out">
        <LogOut size={18} />
      </button>
    </span>
  )
}

function Banners() {
  const { state, error, fetchedAt, refresh } = useLive()
  return (
    <>
      {state?.lab_mode && (
        <div role="status" className="rc-banner rc-banner-lab">
          LAB MODE — simulations are enabled. Simulated effects are marked SIMULATED everywhere. Do not run lab mode where it matters.
        </div>
      )}
      {error && (
        <div role="alert" className="rc-banner rc-banner-error">
          <ServerCrash size={16} aria-hidden />
          <span>
            Backend unreachable ({error}).{' '}
            {fetchedAt ? `Data on screen is STALE — last received ${new Date(fetchedAt).toLocaleTimeString()}.` : 'No data received yet.'} Actions that depend on current state are disabled.
          </span>
          <button type="button" onClick={refresh}>Retry now</button>
        </div>
      )}
    </>
  )
}

export function Layout() {
  const [open, setOpen] = useState(false)
  return (
    <div className="min-h-screen rc-app">
      <header className="rc-header">
        <NavLink to="/" aria-label="RECLAIM overview"><Logo /></NavLink>
        <nav className="rc-nav" aria-label="Main">
          {NAV.map((n) => (
            <NavLink key={n.to} to={n.to} end={n.to === '/'} className={navClass}>
              <span>{n.label}</span><small aria-hidden="true">{n.sub}</small>
            </NavLink>
          ))}
        </nav>
        <div className="rc-header-right">
          <StreamIndicator />
          <OperatorMenu />
          <button type="button" className="rc-mobile-menu" aria-label="Menu" aria-expanded={open} onClick={() => setOpen((o) => !o)}>
            {open ? <X size={19} /> : <Menu size={19} />}
          </button>
        </div>
      </header>
      {open && (
        <nav className="rc-mobile-nav" aria-label="Main">
          {NAV.map((n) => <NavLink key={n.to} to={n.to} end={n.to === '/'} className={navClass} onClick={() => setOpen(false)}><span>{n.label}</span><small aria-hidden="true">{n.sub}</small></NavLink>)}
        </nav>
      )}
      <Banners />
      <main className="rc-main">
        <Suspense fallback={<Loading />}>
          <Outlet />
        </Suspense>
      </main>
    </div>
  )
}

export function Loading({ what = 'Loading' }: { what?: string }) {
  return <p role="status" className="py-16 text-center text-muted">{what}…</p>
}
