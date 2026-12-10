/*
 * Runs one backend operation, records the backend's real answer and then
 * refreshes the displayed data. Success messages are built only from the
 * response; failures carry the backend's status code and error text.
 */
import { useCallback, useState } from 'react'
import { useBackend } from './BackendProvider'
import { errorSummary } from './client'

export interface OperationOutcome {
  ok: boolean
  title: string
  detail: string
  at: number
}

export function useOperation() {
  const { refresh, connection } = useBackend()
  const [pending, setPending] = useState<string | null>(null)
  const [outcome, setOutcome] = useState<OperationOutcome | null>(null)

  const run = useCallback(
    async <T,>(key: string, title: string, fn: () => Promise<T>, describe: (result: T) => string): Promise<T | undefined> => {
      setPending(key)
      setOutcome(null)
      try {
        const result = await fn()
        setOutcome({ ok: true, title, detail: describe(result), at: Date.now() })
        return result
      } catch (err) {
        setOutcome({ ok: false, title, detail: errorSummary(err), at: Date.now() })
        return undefined
      } finally {
        setPending(null)
        await refresh()
      }
    },
    [refresh],
  )

  return { run, pending, outcome, clear: () => setOutcome(null), disabled: pending !== null || connection !== 'online' }
}
