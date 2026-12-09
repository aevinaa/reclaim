import { useLocation } from 'react-router-dom'
import { Menu } from 'lucide-react'
import { routeFor } from '../routes'
import { systemHealth } from '../data/mockData'
import { systemTone, toneDot, toneText } from '../lib/status'
import { titleCase } from '../lib/format'
import { IconButton } from './Button'

/** Translucent top bar: page name, system state, prototype marker. */
export function Header({ onMenu, menuOpen }: { onMenu: () => void; menuOpen: boolean }) {
  const { pathname } = useLocation()
  const route = routeFor(pathname)
  const tone = systemTone[systemHealth.state]

  return (
    <header className="sticky top-0 z-20 flex h-[60px] items-center gap-4 border-b border-white/[0.06] bg-canvas/65 px-5 backdrop-blur-2xl backdrop-saturate-150 sm:px-8 lg:px-12">
      <IconButton label="Open navigation" onClick={onMenu} aria-expanded={menuOpen} aria-controls="app-sidebar" className="-ml-1 lg:hidden">
        <Menu className="h-4 w-4" />
      </IconButton>

      <h1 className="min-w-0 flex-1 truncate text-[15px] font-semibold tracking-[-0.01em] text-ink">{route.title}</h1>

      <div className="flex shrink-0 items-center gap-4">
        <span
          role="status"
          aria-label={`System status: ${systemHealth.headline}`}
          title={systemHealth.detail}
          className="flex h-8 items-center gap-2 rounded-full bg-white/[0.05] px-3 text-[13px] font-medium ring-1 ring-white/[0.06]"
        >
          <span className={`h-2 w-2 rounded-full ${toneDot[tone]}`} aria-hidden />
          <span className={toneText[tone]}>{titleCase(systemHealth.state)}</span>
        </span>
        <span className="hidden text-[13px] text-faint sm:inline" title="Prototype interface showing mock data.">
          Prototype
        </span>
        <span
          className="flex h-8 w-8 items-center justify-center rounded-full bg-white/[0.06] text-[11px] font-semibold text-muted ring-1 ring-white/[0.08]"
          title="Demo operator (mock session — no sign-in)"
          aria-label="Demo operator (mock session)"
          role="img"
        >
          OP
        </span>
      </div>
    </header>
  )
}
