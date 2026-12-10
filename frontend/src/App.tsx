import { lazy } from 'react'
import type { ComponentType } from 'react'
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom'
import { BackendProvider, useBackend } from './api/BackendProvider'
import { config } from './api/config'
import { ConfigError, Layout, Loading, Unavailable } from './components/Shell'
import { Overview } from './pages/Overview'

// Pages other than Overview load on first visit; Security and Audit carry Recharts.
const named = <K extends string>(load: () => Promise<Record<K, ComponentType>>, name: K) => lazy(() => load().then((m) => ({ default: m[name] })))
const Network = named(() => import('./pages/Network'), 'Network')
const Incidents = named(() => import('./pages/Incidents'), 'Incidents')
const Recovery = named(() => import('./pages/Recovery'), 'Recovery')
const Simulation = named(() => import('./pages/Simulation'), 'Simulation')
const Security = named(() => import('./pages/Security'), 'Security')
const Audit = named(() => import('./pages/Audit'), 'Audit')

/* Pages render only once the coordinator has answered at least once. */
function Gate() {
  const { state, connection } = useBackend()
  if (!state) return connection === 'offline' ? <Unavailable /> : <Loading />
  return (
    <Routes>
      <Route element={<Layout />}>
        <Route index element={<Overview />} />
        <Route path="network" element={<Network />} />
        <Route path="incidents" element={<Incidents />} />
        <Route path="recovery" element={<Recovery />} />
        <Route path="simulation" element={<Simulation />} />
        <Route path="security" element={<Security />} />
        <Route path="audit" element={<Audit />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Route>
    </Routes>
  )
}

export function App() {
  if (config.fatal.length) return <ConfigError problems={config.fatal} />
  return (
    <BackendProvider>
      <BrowserRouter>
        <Gate />
      </BrowserRouter>
    </BackendProvider>
  )
}
