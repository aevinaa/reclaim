import { lazy, Suspense } from 'react'
import type { ReactNode } from 'react'
import { Navigate, Route, Routes } from 'react-router-dom'
import { DashboardLayout } from './layouts/DashboardLayout'

// Pages are code-split so each route loads only what it needs.
const Overview = lazy(() => import('./pages/Overview').then((m) => ({ default: m.Overview })))
const PeerNetwork = lazy(() => import('./pages/PeerNetwork').then((m) => ({ default: m.PeerNetwork })))
const Incidents = lazy(() => import('./pages/Incidents').then((m) => ({ default: m.Incidents })))
const Recovery = lazy(() => import('./pages/Recovery').then((m) => ({ default: m.Recovery })))
const Security = lazy(() => import('./pages/Security').then((m) => ({ default: m.Security })))
const Simulation = lazy(() => import('./pages/Simulation').then((m) => ({ default: m.Simulation })))

function Page({ children }: { children: ReactNode }) {
  return (
    <Suspense fallback={<div className="py-16 text-center text-sm text-muted" role="status">Loading…</div>}>
      {children}
    </Suspense>
  )
}

export default function App() {
  return (
    <Routes>
      <Route element={<DashboardLayout />}>
        <Route index element={<Page><Overview /></Page>} />
        <Route path="peers" element={<Page><PeerNetwork /></Page>} />
        <Route path="incidents" element={<Page><Incidents /></Page>} />
        <Route path="recovery" element={<Page><Recovery /></Page>} />
        <Route path="security" element={<Page><Security /></Page>} />
        <Route path="simulation" element={<Page><Simulation /></Page>} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Route>
    </Routes>
  )
}
