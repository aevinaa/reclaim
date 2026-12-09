import { Activity, AlertTriangle, FlaskConical, LayoutDashboard, Network, ShieldCheck } from 'lucide-react'
import type { LucideIcon } from 'lucide-react'

export interface NavRoute {
  path: string
  label: string
  title: string
  description: string
  icon: LucideIcon
}

export const navRoutes: NavRoute[] = [
  { path: '/', label: 'Overview', title: 'Overview', description: 'System health, quorum and recent activity', icon: LayoutDashboard },
  { path: '/peers', label: 'Peer Network', title: 'Peer Network', description: 'Five-peer topology, identity and eligibility', icon: Network },
  { path: '/incidents', label: 'Incidents', title: 'Incident Monitoring', description: 'Detected incidents and their history', icon: AlertTriangle },
  { path: '/recovery', label: 'Recovery', title: 'Recovery', description: 'Recovery Epoch timeline and quorum', icon: Activity },
  { path: '/security', label: 'Security', title: 'Security', description: 'Trust Capsule, verification and audit chain', icon: ShieldCheck },
  { path: '/simulation', label: 'Simulation', title: 'Simulation', description: 'Demo scenarios on a local sandbox', icon: FlaskConical },
]

export function routeFor(pathname: string): NavRoute {
  return navRoutes.find((r) => r.path === pathname) ?? navRoutes[0]
}
