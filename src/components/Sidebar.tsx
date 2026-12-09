import { useRef } from 'react'
import { NavLink, useLocation } from 'react-router-dom'
import { X } from 'lucide-react'
import { navRoutes } from '../routes'
import { DATA_SOURCE } from '../data/mockData'
import { fmtTime } from '../lib/format'
import { IconButton } from './Button'
import { useGlide } from '../lib/useGlide'

/*
 * The RECLAIM mark: five nodes on a trust ring. Three are joined by a filled
 * triangle — a 3-of-5 quorum — and two remain open.
 */
export function LogoMark({ size = 26 }: { size?: number }) {
  // Five nodes, fully interconnected; three of them joined as a solid quorum.
  const c = 12
  const r = 9.5
  const pts = [-90, -18, 54, 126, 198].map((a) => {
    const t = (a * Math.PI) / 180
    return [c + r * Math.cos(t), c + r * Math.sin(t)] as const
  })
  const q = [pts[0], pts[1], pts[3]]
  const pairs: [number, number][] = []
  for (let i = 0; i < 5; i++) for (let j = i + 1; j < 5; j++) pairs.push([i, j])
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" aria-hidden>
      <polygon points={q.map(([x, y]) => `${x.toFixed(2)},${y.toFixed(2)}`).join(' ')} fill="#3db39f" />
      {pairs.map(([i, j]) => (
        <line key={`${i}${j}`} x1={pts[i][0]} y1={pts[i][1]} x2={pts[j][0]} y2={pts[j][1]} stroke="#ebe6dc" strokeOpacity="0.55" strokeWidth="0.7" />
      ))}
      {pts.map(([x, y], i) => {
        const on = i === 0 || i === 1 || i === 3
        return <circle key={i} cx={x} cy={y} r={on ? 2.2 : 1.8} fill={on ? '#ebe6dc' : '#0d141a'} stroke={on ? 'none' : '#ebe6dc'} strokeWidth="0.9" />
      })}
    </svg>
  )
}

export function Wordmark() {
  return (
    <div className="flex items-center gap-2.5">
      <LogoMark />
      <div className="leading-none">
        <div className="text-[16px] font-semibold tracking-[0.2em] text-ink">RECLAIM</div>
        <div className="mt-1 text-[11px] font-medium text-faint">Trust &amp; recovery</div>
      </div>
    </div>
  )
}

interface SidebarProps {
  open: boolean
  onClose: () => void
}

export function Sidebar({ open, onClose }: SidebarProps) {
  const { pathname } = useLocation()
  const list = useRef<HTMLUListElement>(null)
  const mark = useGlide(list, 'a[aria-current="page"]', pathname)

  return (
    <>
      <div
        className={`fixed inset-0 z-30 bg-black/60 transition-opacity lg:hidden ${open ? 'opacity-100' : 'pointer-events-none opacity-0'}`}
        onClick={onClose}
        aria-hidden
      />
      <aside
        id="app-sidebar"
        aria-label="Sidebar"
        className={`fixed inset-y-0 left-0 z-40 flex w-56 flex-col border-r border-white/[0.05] bg-canvas/80 backdrop-blur-2xl transition-transform duration-300 lg:translate-x-0 ${
          open ? 'translate-x-0' : '-translate-x-full'
        }`}
      >
        <div className="flex h-[60px] items-center justify-between px-5">
          <Wordmark />
          <IconButton label="Close navigation" size="sm" onClick={onClose} className="lg:hidden">
            <X className="h-4 w-4" />
          </IconButton>
        </div>

        <nav className="flex-1 overflow-y-auto px-3 pt-6" aria-label="Primary">

          <ul ref={list} className="relative">
            {/* One highlight that glides to the current page */}
            {mark && (
              <li
                aria-hidden
                className="pointer-events-none absolute inset-x-0 rounded-xl bg-white/[0.075] shadow-[inset_0_1px_0_rgb(255_255_255/0.06)] transition-[top,height] duration-[var(--dur-state)] ease-[var(--ease-out)]"
                style={{ top: mark.top, height: mark.height }}
              />
            )}
            {navRoutes.map(({ path, label }, i) => (
              <li key={path}>
                <NavLink
                  to={path}
                  end={path === '/'}
                  onClick={onClose}
                  className={({ isActive }) =>
                    `group relative flex items-baseline gap-3 rounded-xl px-3 py-2 text-[14.5px] font-medium transition-colors duration-[var(--dur-control)] ${
                      isActive ? 'text-ink' : 'text-muted hover:bg-white/[0.03] hover:text-ink'
                    }`
                  }
                >
                  {({ isActive }) => (
                    <>
                      <span className={`font-mono text-[12px] transition-colors duration-[var(--dur-control)] ${isActive ? 'text-accent' : 'text-faint group-hover:text-muted'}`} aria-hidden>
                        {String(i + 1).padStart(2, '0')}
                      </span>
                      {label}
                    </>
                  )}
                </NavLink>
              </li>
            ))}
          </ul>
        </nav>

        <p className="px-6 pb-6 text-[12px] leading-5 text-faint">
          Prototype · mock data
          <br />
          Snapshot <span className="font-mono">{fmtTime(DATA_SOURCE.snapshotAt)}</span> UTC
        </p>
      </aside>
    </>
  )
}
