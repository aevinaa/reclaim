import { Suspense, useEffect, useRef, useState } from 'react'
import type { ReactNode } from 'react'
import { NavLink, Outlet, useLocation } from 'react-router-dom'
import { Bell, Menu, RefreshCw, ServerCrash, Settings2, X } from 'lucide-react'
import { useBackend } from '../api/BackendProvider'
import { config } from '../api/config'
import { eventTone } from '../lib/events'
import { fmtTime, humanize } from '../lib/format'
import { Button, Dot } from './ui'

export const NAV = [
  { to: '/', label: 'Overview' },
  { to: '/network', label: 'Network' },
  { to: '/incidents', label: 'Incidents' },
  { to: '/recovery', label: 'Recovery' },
  { to: '/simulation', label: 'Simulation' },
  { to: '/security', label: 'Security' },
  { to: '/audit', label: 'Audit' },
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

/** Live audit-stream status and the newest events received over it. */
function EventFeed() {
  const { stream, unseen, markSeen } = useBackend()
  const [open, setOpen] = useState(false)
  const ref = useRef<HTMLDivElement>(null)
  useEffect(() => {
    if (!open) return
    const close = (e: MouseEvent) => {
      if (!ref.current?.contains(e.target as Node)) setOpen(false)
    }
    window.addEventListener('mousedown', close)
    return () => window.removeEventListener('mousedown', close)
  }, [open])
  const [shown, setShown] = useState(unseen)
  return (
    <div ref={ref} className="relative">
      <button
        type="button"
        aria-label={`Live audit events${unseen.length ? `, ${unseen.length} new` : ''}`}
        aria-expanded={open}
        onClick={() => {
          setShown(unseen)
          setOpen((o) => !o)
          markSeen()
        }}
        className="relative flex h-9 w-9 items-center justify-center rounded-full text-muted transition-colors hover:bg-white/[0.06] hover:text-ink"
      >
        <Bell className="h-[18px] w-[18px]" />
        {unseen.length > 0 && <span className="absolute right-1.5 top-1.5 h-2 w-2 rounded-full bg-crimson" aria-hidden />}
      </button>
      {open && (
        <div className="glass-panel fade-in absolute right-0 top-11 z-50 w-[min(92vw,380px)] !bg-[#141215]/95 p-2">
          <p className="flex items-center gap-2 px-3 pb-2 pt-2 text-[13px] text-muted">
            <Dot tone={stream === 'live' ? 'ok' : 'warn'} pulse={stream === 'live'} />
            {stream === 'live' ? 'Live stream connected (GET /api/events)' : 'Live stream not connected'}
          </p>
          {shown.length === 0 ? (
            <p className="px-3 pb-3 text-[13.5px] text-faint">No new events since you last looked.</p>
          ) : (
            <ul className="max-h-80 overflow-auto">
              {shown.map((e) => (
                <li key={e.sequence} className="flex items-start gap-3 rounded-lg px-3 py-2 text-[13.5px]">
                  <Dot tone={eventTone(e.event_type)} />
                  <span className="min-w-0 flex-1">
                    <span className="block text-ink">{humanize(e.event_type)}</span>
                    <span className="text-faint">
                      #{e.sequence} · {e.actor} · {fmtTime(e.timestamp)}
                    </span>
                  </span>
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
    </div>
  )
}

function ConnectionIndicator() {
  const { connection, state } = useBackend()
  const label = connection === 'online' ? state?.runtime_mode ?? 'Connected' : connection === 'connecting' ? 'Connecting…' : 'Offline'
  const tone = connection === 'online' ? 'ok' : connection === 'connecting' ? 'neutral' : 'crimson'
  return (
    <span className="hidden items-center gap-2 rounded-full px-3 py-1.5 text-[13px] text-muted ring-1 ring-inset ring-line sm:flex" title={config.coordinatorUrl ?? ''}>
      <Dot tone={tone} pulse={connection === 'online'} />
      {label}
    </span>
  )
}

function StaleBanner() {
  const { connection, state, updatedAt, error, refresh } = useBackend()
  if (connection !== 'offline' || !state) return null
  return (
    <div role="alert" className="border-b border-crimson/30 bg-crimson/[0.1] px-5 py-2.5 text-[14px] text-[#ffd9db]">
      <div className="mx-auto flex max-w-[1240px] flex-wrap items-center gap-x-3 gap-y-1">
        <ServerCrash className="h-4 w-4" aria-hidden />
        <span>
          Coordinator unreachable ({error}). Showing the last response, received at {updatedAt ? new Date(updatedAt).toLocaleTimeString() : '—'}. Actions are disabled.
        </span>
        <button type="button" onClick={() => void refresh()} className="ml-auto underline underline-offset-4">
          Retry now
        </button>
      </div>
    </div>
  )
}

export function Layout() {
  const [menu, setMenu] = useState(false)
  const { pathname } = useLocation()
  useEffect(() => setMenu(false), [pathname])
  return (
    <div className="relative min-h-screen">
      <div className="ambient" aria-hidden />
      <div className="relative z-10">
        <header className="sticky top-0 z-40 border-b border-line bg-canvas/70 backdrop-blur-2xl">
          <div className="mx-auto flex h-16 max-w-[1240px] items-center gap-6 px-5 sm:px-8">
            <NavLink to="/" aria-label="RECLAIM overview">
              <Logo />
            </NavLink>
            <nav aria-label="Primary" className="mx-auto hidden items-center gap-1 lg:flex">
              {NAV.map((n) => (
                <NavLink key={n.to} to={n.to} end={n.to === '/'} className={navClass}>
                  {n.label}
                </NavLink>
              ))}
            </nav>
            <div className="ml-auto flex items-center gap-2 lg:ml-0">
              <ConnectionIndicator />
              <EventFeed />
              <button
                type="button"
                className="flex h-9 w-9 items-center justify-center rounded-full text-muted hover:bg-white/[0.06] hover:text-ink lg:hidden"
                aria-label={menu ? 'Close navigation' : 'Open navigation'}
                aria-expanded={menu}
                onClick={() => setMenu((m) => !m)}
              >
                {menu ? <X className="h-5 w-5" /> : <Menu className="h-5 w-5" />}
              </button>
            </div>
          </div>
          {menu && (
            <nav aria-label="Primary mobile" className="fade-in border-t border-line px-5 pb-4 pt-2 lg:hidden">
              {NAV.map((n) => (
                <NavLink key={n.to} to={n.to} end={n.to === '/'} className={({ isActive }) => `block rounded-lg px-3 py-2.5 text-[15px] ${isActive ? 'bg-crimson/[0.14] text-[#ffd9db]' : 'text-muted'}`}>
                  {n.label}
                </NavLink>
              ))}
            </nav>
          )}
        </header>
        <StaleBanner />
        <main className="mx-auto max-w-[1240px] px-5 pb-24 sm:px-8">
          <div key={pathname}>
            <Suspense fallback={<p className="pt-16 text-[14px] text-muted">Loading page…</p>}>
              <Outlet />
            </Suspense>
          </div>
        </main>
        <footer className="mx-auto max-w-[1240px] border-t border-line px-5 py-6 text-[13px] text-faint sm:px-8">
          Data from the PhoenixMesh coordinator at <span className="font-mono">{config.coordinatorUrl}</span>. The coordinator keeps state in memory; figures cover the
          time since it started.
        </footer>
      </div>
    </div>
  )
}

/* ── Full-screen states ─────────────────────────────────────────────── */

function Centered({ children }: { children: ReactNode }) {
  return (
    <div className="relative min-h-screen">
      <div className="ambient" aria-hidden />
      <div className="relative z-10 mx-auto flex min-h-screen max-w-xl flex-col justify-center px-6 py-16">
        <Logo />
        <div className="mt-10">{children}</div>
      </div>
    </div>
  )
}

export function ConfigError({ problems }: { problems: string[] }) {
  return (
    <Centered>
      <p className="eyebrow flex items-center gap-2 text-crimson-soft">
        <Settings2 className="h-4 w-4" /> Configuration required
      </p>
      <h1 className="display mt-3 text-[36px]">The backend URL is not configured.</h1>
      <ul className="mt-5 space-y-1 text-[15px] text-muted">
        {problems.map((p) => (
          <li key={p}>· {p}</li>
        ))}
      </ul>
      <p className="mt-6 text-[15px] text-muted">
        Copy <span className="font-mono text-ink">frontend/.env.example</span> to <span className="font-mono text-ink">frontend/.env</span>, set{' '}
        <span className="font-mono text-ink">VITE_COORDINATOR_URL</span>, then restart <span className="font-mono text-ink">npm run dev</span> (or rebuild).
      </p>
    </Centered>
  )
}

export function Unavailable() {
  const { error, refresh, connection } = useBackend()
  const [busy, setBusy] = useState(false)
  return (
    <Centered>
      <p className="eyebrow flex items-center gap-2 text-crimson-soft">
        <ServerCrash className="h-4 w-4" /> Coordinator unavailable
      </p>
      <h1 className="display mt-3 text-[36px]">RECLAIM cannot reach the PhoenixMesh coordinator.</h1>
      <p className="mt-5 text-[15px] text-muted">
        Tried <span className="font-mono text-ink">{config.coordinatorUrl}/api/state</span>
        {error ? (
          <>
            : <span className="text-ink">{error}</span>
          </>
        ) : null}
        . No data is shown until the coordinator answers.
      </p>
      <p className="mt-4 text-[15px] text-muted">
        Start the backend (see README: <span className="font-mono text-ink">scripts/start-local.ps1</span> or <span className="font-mono text-ink">docker compose up</span>) and check that the URL
        and port match.
      </p>
      <div className="mt-8 flex items-center gap-3">
        <Button
          variant="primary"
          busy={busy || connection === 'connecting'}
          icon={<RefreshCw className="h-4 w-4" />}
          onClick={async () => {
            setBusy(true)
            await refresh()
            setBusy(false)
          }}
        >
          Retry
        </Button>
        <span className="text-[13.5px] text-faint">Retries automatically every {Math.round(config.pollIntervalMs / 1000)} s.</span>
      </div>
    </Centered>
  )
}

export function Loading() {
  return (
    <Centered>
      <p className="flex items-center gap-3 text-[15px] text-muted">
        <span className="h-4 w-4 rounded-full border-2 border-crimson/30 border-t-crimson spin" aria-hidden />
        Connecting to the coordinator at <span className="font-mono text-ink">{config.coordinatorUrl}</span>…
      </p>
    </Centered>
  )
}
