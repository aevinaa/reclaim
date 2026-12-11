/*
 * Live system state (§22.1 F-2, F-3).
 *  - GET /api/v2/state is fetched on start, on every SSE "change" event from
 *    /api/v2/events, and by polling every 3 s while the stream is down.
 *  - `version` increments on every change so pages refetch their own views.
 *  - Data older than 10 s is STALE. On failure the last real response stays
 *    visible ONLY with its timestamp and the STALE label; nothing is substituted.
 */
import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react'
import type { ReactNode } from 'react'
import { errorSummary } from './client'
import { api } from './gateway'
import type { StateView } from './types'

export const STALE_MS = 10_000

interface LiveCtx {
  state: StateView | null
  fetchedAt: number | null
  error: string | null
  stream: 'connecting' | 'live' | 'polling'
  version: number
  now: number
  refresh: () => void
}

const Ctx = createContext<LiveCtx | null>(null)

export function LiveProvider({ children }: { children: ReactNode }) {
  const [state, setState] = useState<StateView | null>(null)
  const [fetchedAt, setFetchedAt] = useState<number | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [stream, setStream] = useState<LiveCtx['stream']>('connecting')
  const [version, setVersion] = useState(0)
  const [now, setNow] = useState(Date.now())
  const inflight = useRef(false)

  const refresh = useCallback(() => {
    if (inflight.current) return
    inflight.current = true
    api
      .state()
      .then((s) => {
        setState(s)
        setFetchedAt(Date.now())
        setError(null)
      })
      .catch((e) => setError(errorSummary(e)))
      .finally(() => {
        inflight.current = false
        setVersion((v) => v + 1)
      })
  }, [])

  useEffect(() => {
    refresh()
    const es = new EventSource('/api/v2/events')
    es.addEventListener('hello', () => setStream('live'))
    es.addEventListener('change', () => refresh())
    es.onerror = () => setStream('polling')
    return () => es.close()
  }, [refresh])

  useEffect(() => {
    const t = setInterval(() => {
      setNow(Date.now())
      if (stream !== 'live') refresh()
    }, 3000)
    return () => clearInterval(t)
  }, [stream, refresh])

  const value = useMemo(() => ({ state, fetchedAt, error, stream, version, now, refresh }), [state, fetchedAt, error, stream, version, now, refresh])
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>
}

export function useLive(): LiveCtx {
  const c = useContext(Ctx)
  if (!c) throw new Error('useLive outside LiveProvider')
  return c
}

/** Fetches a view and refetches it whenever the live state changes. */
export function useResource<T>(load: () => Promise<T>, deps: unknown[] = []) {
  const { version } = useLive()
  const [data, setData] = useState<T | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [fetchedAt, setFetchedAt] = useState<number | null>(null)
  const [loading, setLoading] = useState(true)
  const loadRef = useRef(load)
  loadRef.current = load
  const reload = useCallback(() => {
    loadRef
      .current()
      .then((d) => {
        setData(d)
        setError(null)
        setFetchedAt(Date.now())
      })
      .catch((e) => setError(errorSummary(e)))
      .finally(() => setLoading(false))
  }, [])
  useEffect(reload, [version, reload, ...deps])
  return { data, error, fetchedAt, loading, reload }
}
