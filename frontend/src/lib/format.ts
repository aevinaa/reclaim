/* Formatting helpers. Pure functions over backend values; nothing invented. */

const ZERO_TIME_PREFIX = '0001-01-01'

/** Go serialises an unset time.Time as 0001-01-01T00:00:00Z. */
export function isUnsetTime(iso: string | null | undefined): boolean {
  return !iso || iso.startsWith(ZERO_TIME_PREFIX)
}

export function fmtDateTime(iso: string | null | undefined): string {
  if (isUnsetTime(iso)) return '—'
  const d = new Date(iso as string)
  return d.toLocaleString(undefined, { month: 'short', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit' })
}

export function fmtTime(iso: string | null | undefined): string {
  if (isUnsetTime(iso)) return '—'
  return new Date(iso as string).toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit', second: '2-digit' })
}

/** "4 s ago", "3 min ago"; "—" for unset times. */
export function fmtAgo(iso: string | null | undefined, now = Date.now()): string {
  if (isUnsetTime(iso)) return '—'
  const s = Math.round((now - new Date(iso as string).getTime()) / 1000)
  if (s < 0) return 'just now'
  if (s < 60) return `${s} s ago`
  if (s < 3600) return `${Math.floor(s / 60)} min ago`
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`
  return `${Math.floor(s / 86400)} d ago`
}

/** Remaining time until iso as "m:ss", or null when already past. */
export function fmtRemaining(iso: string | null | undefined, now = Date.now()): string | null {
  if (isUnsetTime(iso)) return null
  const ms = new Date(iso as string).getTime() - now
  if (ms <= 0) return null
  const total = Math.floor(ms / 1000)
  return `${Math.floor(total / 60)}:${String(total % 60).padStart(2, '0')}`
}

export function fmtDuration(ms: number): string {
  if (!Number.isFinite(ms) || ms < 0) return '—'
  if (ms < 1000) return `${Math.round(ms)} ms`
  const s = ms / 1000
  if (s < 60) return `${s.toFixed(1)} s`
  return `${Math.floor(s / 60)} min ${Math.round(s % 60)} s`
}

/** Shortens long hashes/keys/signatures: "4f2d9a…7e3c". */
export function short(value: string | null | undefined, head = 8, tail = 4): string {
  if (!value) return '—'
  return value.length <= head + tail + 1 ? value : `${value.slice(0, head)}…${value.slice(-tail)}`
}

/** "WORKLOAD_TAMPERED" → "Workload tampered" */
export function humanize(code: string | null | undefined): string {
  if (!code) return '—'
  const s = code.replace(/[_-]+/g, ' ').toLowerCase()
  return s.charAt(0).toUpperCase() + s.slice(1)
}

/** "peer-3" → "P3" for compact chips; other ids unchanged. */
export function peerShort(id: string): string {
  const m = /^peer-(\d+)$/.exec(id)
  return m ? `P${m[1]}` : id
}

export function list(values: string[] | null | undefined): string {
  return values && values.length ? values.join(', ') : '—'
}
