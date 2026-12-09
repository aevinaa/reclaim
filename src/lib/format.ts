// All timestamps are ISO-8601 UTC strings and are displayed in UTC so every
// page shows the same clock regardless of the viewer's time zone.

const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec']

export function fmtTime(iso: string): string {
  return iso.slice(11, 19)
}

export function fmtShortTime(iso: string): string {
  return iso.slice(11, 16)
}

export function fmtDate(iso: string): string {
  const d = new Date(iso)
  return `${String(d.getUTCDate()).padStart(2, '0')} ${MONTHS[d.getUTCMonth()]} ${d.getUTCFullYear()}`
}

export function fmtDateTime(iso: string): string {
  return `${fmtDate(iso)}, ${fmtTime(iso)} UTC`
}

/** Human duration between two ISO timestamps, e.g. "4 min 12 s". */
export function fmtDuration(fromIso: string, toIso: string): string {
  const s = Math.max(0, Math.round((Date.parse(toIso) - Date.parse(fromIso)) / 1000))
  if (s < 60) return `${s} s`
  const m = Math.floor(s / 60)
  const rest = s % 60
  if (m < 60) return rest ? `${m} min ${rest} s` : `${m} min`
  const h = Math.floor(m / 60)
  return `${h} h ${m % 60} min`
}

export function titleCase(value: string): string {
  return value
    .toLowerCase()
    .split('_')
    .map((w) => (w ? w[0].toUpperCase() + w.slice(1) : w))
    .join(' ')
}

/** Offset from an origin timestamp, formatted as "T+1:05". */
export function fmtOffset(originIso: string, iso: string): string {
  const s = Math.round((Date.parse(iso) - Date.parse(originIso)) / 1000)
  const sign = s < 0 ? '−' : '+'
  const abs = Math.abs(s)
  return `T${sign}${Math.floor(abs / 60)}:${String(abs % 60).padStart(2, '0')}`
}
