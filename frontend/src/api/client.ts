/*
 * The one place the app performs HTTP. Every request goes through `request`,
 * which adds a timeout, parses JSON and turns the backend's error envelope
 * ({"ok":false,"error":"..."}) into an ApiError carrying the real message
 * and status code. Nothing here substitutes data when a call fails.
 */

export type ApiErrorKind = 'network' | 'timeout' | 'http' | 'parse' | 'config'

export class ApiError extends Error {
  readonly kind: ApiErrorKind
  readonly status: number | null
  readonly url: string
  constructor(kind: ApiErrorKind, message: string, url: string, status: number | null = null) {
    super(message)
    this.name = 'ApiError'
    this.kind = kind
    this.status = status
    this.url = url
  }
  /** One line for the UI: status code (when there is one) and the backend's message. */
  get summary(): string {
    return this.status ? `HTTP ${this.status} · ${this.message}` : this.message
  }
}

export interface RequestOptions {
  method?: 'GET' | 'POST'
  body?: unknown
  /** Milliseconds before the request is aborted. */
  timeoutMs?: number
  /** Non-2xx statuses whose JSON body is a meaningful answer, not a failure. */
  acceptStatus?: number[]
  signal?: AbortSignal
}

export interface ApiResponse<T> {
  status: number
  data: T
}

async function send(base: string | null, path: string, opts: RequestOptions): Promise<{ res: Response; url: string; text: string }> {
  if (!base) throw new ApiError('config', 'Backend URL is not configured', path)
  const url = base + path
  const controller = new AbortController()
  const timeout = setTimeout(() => controller.abort(new DOMException('timeout', 'TimeoutError')), opts.timeoutMs ?? 8000)
  const onAbort = () => controller.abort(opts.signal?.reason)
  opts.signal?.addEventListener('abort', onAbort)
  try {
    const res = await fetch(url, {
      method: opts.method ?? 'GET',
      headers: opts.body !== undefined ? { 'Content-Type': 'application/json' } : undefined,
      body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
      signal: controller.signal,
      cache: 'no-store',
    })
    const text = await res.text()
    return { res, url, text }
  } catch (err) {
    if (controller.signal.aborted && !opts.signal?.aborted) {
      throw new ApiError('timeout', `No response from ${base} within ${(opts.timeoutMs ?? 8000) / 1000} s`, url)
    }
    if (opts.signal?.aborted) throw err
    throw new ApiError('network', `Cannot reach ${base}`, url)
  } finally {
    clearTimeout(timeout)
    opts.signal?.removeEventListener('abort', onAbort)
  }
}

/** JSON request. Resolves with the parsed body and status, or throws ApiError. */
export async function request<T>(base: string | null, path: string, opts: RequestOptions = {}): Promise<ApiResponse<T>> {
  const { res, url, text } = await send(base, path, opts)
  let data: unknown = null
  if (text) {
    try {
      data = JSON.parse(text)
    } catch {
      if (res.ok) throw new ApiError('parse', 'Response was not valid JSON', url, res.status)
    }
  }
  if (res.ok || opts.acceptStatus?.includes(res.status)) {
    return { status: res.status, data: data as T }
  }
  const message =
    data && typeof data === 'object' && 'error' in data && typeof (data as { error: unknown }).error === 'string'
      ? (data as { error: string }).error.trim()
      : text.trim() || res.statusText || 'Request failed'
  throw new ApiError('http', unwrap(message), url, res.status)
}

/* payment-api forwards the coordinator's error body as its own error text,
   e.g. '{"error":"workload attestation mismatch","ok":false}'. Show the
   innermost message. */
function unwrap(message: string): string {
  let m = message
  for (let i = 0; i < 3; i++) {
    try {
      const inner = JSON.parse(m)
      if (inner && typeof inner === 'object' && typeof inner.error === 'string') {
        m = inner.error.trim()
        continue
      }
    } catch {
      /* not JSON: done */
    }
    break
  }
  return m
}

/** Plain-text request (used for the Prometheus /metrics endpoint). */
export async function requestText(base: string | null, path: string, opts: RequestOptions = {}): Promise<string> {
  const { res, url, text } = await send(base, path, opts)
  if (!res.ok) throw new ApiError('http', text.trim() || res.statusText, url, res.status)
  return text
}

export function errorSummary(err: unknown): string {
  if (err instanceof ApiError) return err.summary
  if (err instanceof Error) return err.message
  return String(err)
}
