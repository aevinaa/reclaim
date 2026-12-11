import { lazy } from 'react'
import type { ComponentType } from 'react'
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom'
import { LiveProvider } from './api/Live'
import { SessionProvider, useSession } from './api/Session'
import { Layout, Loading } from './components/Shell'
import { Login } from './pages/Login'
import { NetworkBackground } from './components/NetworkBackground'
import { Overview } from './pages/Overview'

const named = <K extends string>(load: () => Promise<Record<K, ComponentType>>, name: K) => lazy(() => load().then((m) => ({ default: m[name] })))
const Network = named(() => import('./pages/Network'), 'Network')
const Incidents = named(() => import('./pages/Incidents'), 'Incidents')
const Recovery = named(() => import('./pages/Recovery'), 'Recovery')
const Security = named(() => import('./pages/Security'), 'Security')
const Lab = named(() => import('./pages/Lab'), 'Lab')

/* Without a valid session only the login page exists; on expiry everything in memory is dropped. */
function Gate() {
  const { session, checking } = useSession()
  if (checking) return <Loading what="Checking session" />
  if (!session) return <Login />
  return (
    <LiveProvider key={session.operator_id}>
      <Routes>
        <Route element={<Layout />}>
          <Route index element={<Overview />} />
          <Route path="network" element={<Network />} />
          <Route path="incidents" element={<Incidents />} />
          <Route path="recovery" element={<Recovery />} />
          <Route path="security" element={<Security />} />
          <Route path="lab" element={<Lab />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Route>
      </Routes>
    </LiveProvider>
  )
}

export function App() {
  return (
    <SessionProvider>
      <BrowserRouter>
        <div className="rc-site">
          <NetworkBackground />
          <Gate />
        </div>
      </BrowserRouter>
    </SessionProvider>
  )
}
