import type { ReactNode } from 'react'
import { STALE_MS, useLive } from '../api/Live'
import { fmtTime } from '../lib/format'
import { Badge } from './ui'

/** "as of <server time>" plus STALE when the data is older than 10 s (§22.1 F-2). */
export function AsOf({ serverTime, fetchedAt }: { serverTime?: string | null; fetchedAt: number | null }) {
  const { now } = useLive()
  const stale = !fetchedAt || now - fetchedAt > STALE_MS
  return (
    <span className="inline-flex items-center gap-2 text-[12.5px] text-faint">
      as of {serverTime ? fmtTime(serverTime) : '—'}
      {stale && <Badge tone="crimson">STALE</Badge>}
    </span>
  )
}

/** Loading / error / content wrapper. On error the last real data stays only when labelled STALE. */
export function ResourceState<T>({ r, children, what }: { r: { data: T | null; error: string | null; loading: boolean }; children: (d: T) => ReactNode; what: string }) {
  if (r.loading && !r.data) return <p className="py-6 text-[14px] text-muted">Loading {what}…</p>
  if (!r.data)
    return (
      <p role="alert" className="rounded-xl bg-crimson/[0.08] px-4 py-3 text-[14px] text-[#ffd9db] ring-1 ring-inset ring-crimson/25">
        Could not load {what}: {r.error ?? 'no response'}
      </p>
    )
  return (
    <>
      {r.error && (
        <p role="alert" className="mb-3 rounded-xl bg-crimson/[0.08] px-4 py-2 text-[13.5px] text-[#ffd9db] ring-1 ring-inset ring-crimson/25">
          Refresh failed ({r.error}). The data below is STALE.
        </p>
      )}
      {children(r.data)}
    </>
  )
}

export function Simulated() {
  return <Badge tone="violet">SIMULATED</Badge>
}
