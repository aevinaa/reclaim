/*
 * Backend location, read from environment variables at build time.
 * There are deliberately no hard-coded fallbacks: if a URL is missing the
 * app shows a configuration screen instead of guessing a host.
 */

function readUrl(name: string, value: string | undefined): { url: string | null; problem: string | null } {
  const raw = (value ?? '').trim()
  if (!raw) return { url: null, problem: `${name} is not set` }
  try {
    const parsed = new URL(raw)
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return { url: null, problem: `${name} must be an http(s) URL` }
    }
    return { url: raw.replace(/\/+$/, ''), problem: null }
  } catch {
    return { url: null, problem: `${name} is not a valid URL: "${raw}"` }
  }
}

const coordinator = readUrl('VITE_COORDINATOR_URL', import.meta.env.VITE_COORDINATOR_URL)
const payment = readUrl('VITE_PAYMENT_URL', import.meta.env.VITE_PAYMENT_URL)

const poll = Number(import.meta.env.VITE_POLL_INTERVAL_MS)

export const config = {
  coordinatorUrl: coordinator.url,
  paymentUrl: payment.url,
  /** Between 1 s and 60 s; defaults to 3 s. */
  pollIntervalMs: Number.isFinite(poll) && poll >= 1000 && poll <= 60000 ? poll : 3000,
  /** Problems that prevent the app from talking to the coordinator at all. */
  fatal: [coordinator.problem].filter(Boolean) as string[],
  /** Problems that disable only the payment workload test. */
  warnings: [payment.problem].filter(Boolean) as string[],
}
