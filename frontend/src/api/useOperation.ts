/*
 * Runs one backend operation and records the backend's real answer (§22.1 F-1).
 * Success is reported only from the response; afterwards the live state is
 * refetched so the page shows the new backend state, not an optimistic guess.
 */
import { useCallback, useState } from 'react'
import { useLive } from './Live'
import { errorSummary } from './client'

export interface OperationOutcome {
  ok: boolean
  title: string
  detail: string
  at: number
}

export function useOperation() {
  const { refresh } = useLive()
  const [pending, setPending] = useState<string | null>(null)
  const [outcome, setOutcome] = useState<OperationOutcome | null>(null)
  const run = useCallback(
    async <T,>(key: string, title: string, fn: () => Promise<T>, describe: (r: T) => string): Promise<T | undefined> => {
      setPending(key)
      setOutcome(null)
      try {
        const r = await fn()
        setOutcome({ ok: true, title, detail: describe(r), at: Date.now() })
        return r
      } catch (e) {
        setOutcome({ ok: false, title, detail: errorSummary(e), at: Date.now() })
        return undefined
      } finally {
        setPending(null)
        refresh()
      }
    },
    [refresh],
  )
  return { run, pending, outcome, clear: () => setOutcome(null) }
}
