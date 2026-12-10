/*
 * Live backend state for the whole app.
 *
 *  - GET /api/state is polled (VITE_POLL_INTERVAL_MS), because peer liveness
 *    changes without producing audit events.
 *  - GET /api/audit is fetched on start and whenever the server-sent event
 *    stream (GET /api/events) announces a new audit event.
 *  - refresh() is called after every state-changing operation.
 *
 * When a request fails the previous response is kept but marked stale, and
 * the UI says so; nothing is ever substituted for missing data.
 */
import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react'
import type { ReactNode } from 'react'
import { config } from './config'
import { coordinator } from './coordinator'
import { ApiError, errorSummary } from './client'
import type { AuditEvent, AuditLog, CoordinatorState } from './types'

export type Connection = 'connecting' | 'online' | 'offline'
export type Stream = 'connecting' | 'live' | 'down'

interface BackendValue {
  state: CoordinatorState | null
  audit: AuditLog | null
  connection: Connection
  stream: Stream
  /** Last successful /api/state response time (ms since epoch). */
  updatedAt: number | null
  error: string | null
  /** Audit events received over the live stream since the user last opened the feed. */
  unseen: AuditEvent[]
  markSeen: () => void
  refresh: () => Promise<void>
}

const Ctx = createContext<BackendValue | null>(null)

export function BackendProvider({ children }: { children: ReactNode }) {
  const [state, setState] = useState<CoordinatorState | null>(null)
  const [audit, setAudit] = useState<AuditLog | null>(null)
  const [connection, setConnection] = useState<Connection>('connecting')
  const [stream, setStream] = useState<Stream>('connecting')
  const [updatedAt, setUpdatedAt] = useState<number | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [unseen, setUnseen] = useState<AuditEvent[]>([])
  const inflight = useRef<Promise<void> | null>(null)

  const loadState = useCallback(async () => {
    try {
      const r = await coordinator.state()
      setState(r.data)
      setUpdatedAt(Date.now())
      setConnection('online')
      setError(null)
    } catch (err) {
      setConnection('offline')
      setError(err instanceof ApiError ? err.summary : errorSummary(err))
    }
  }, [])

  const loadAudit = useCallback(async () => {
    try {
      const r = await coordinator.audit()
      setAudit(r.data)
    } catch {
      /* connection state is reported by loadState */
    }
  }, [])

  const refresh = useCallback(() => {
    if (!inflight.current) {
      inflight.current = Promise.all([loadState(), loadAudit()])
        .then(() => undefined)
        .finally(() => {
          inflight.current = null
        })
    }
    return inflight.current
  }, [loadState, loadAudit])

  // Initial load and polling.
  useEffect(() => {
    void refresh()
    const id = setInterval(() => void loadState(), config.pollIntervalMs)
    // The full audit chain is re-read periodically too, in case the stream drops.
    const auditId = setInterval(() => void loadAudit(), Math.max(10000, config.pollIntervalMs * 3))
    return () => {
      clearInterval(id)
      clearInterval(auditId)
    }
  }, [refresh, loadState, loadAudit])

  // Live audit stream.
  useEffect(() => {
    const url = coordinator.eventsUrl()
    if (!url) return
    let es: EventSource | null = null
    let retry: ReturnType<typeof setTimeout> | null = null
    let debounce: ReturnType<typeof setTimeout> | null = null
    let closed = false
    const open = () => {
      setStream('connecting')
      es = new EventSource(url)
      es.onopen = () => setStream('live')
      es.addEventListener('security', (msg) => {
        try {
          const event = JSON.parse((msg as MessageEvent<string>).data) as AuditEvent
          setUnseen((prev) => [event, ...prev].slice(0, 50))
        } catch {
          /* ignore malformed frames */
        }
        if (debounce) clearTimeout(debounce)
        debounce = setTimeout(() => void refresh(), 250)
      })
      es.onerror = () => {
        setStream('down')
        es?.close()
        if (!closed) retry = setTimeout(open, 4000)
      }
    }
    open()
    return () => {
      closed = true
      es?.close()
      if (retry) clearTimeout(retry)
      if (debounce) clearTimeout(debounce)
    }
  }, [refresh])

  const markSeen = useCallback(() => setUnseen([]), [])

  const value = useMemo<BackendValue>(
    () => ({ state, audit, connection, stream, updatedAt, error, unseen, markSeen, refresh }),
    [state, audit, connection, stream, updatedAt, error, unseen, markSeen, refresh],
  )
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>
}

export function useBackend(): BackendValue {
  const v = useContext(Ctx)
  if (!v) throw new Error('useBackend outside BackendProvider')
  return v
}

/** The coordinator state, for pages rendered only once it has loaded. */
export function useCoordinatorState(): CoordinatorState {
  const { state } = useBackend()
  if (!state) throw new Error('state not loaded')
  return state
}
