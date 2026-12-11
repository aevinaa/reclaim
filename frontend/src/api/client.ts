/*
 * The one place the console performs HTTP. Same-origin requests to the operator
 * gateway with the session cookie; every state-changing request carries the CSRF
 * token. Failures become ApiError with the backend's real status and message.
 * Nothing here substitutes data when a call fails.
 */

export type ApiErrorKind = 'network' | 'timeout' | 'http' | 'parse'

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
  get summary(): string {
    return this.status ? `HTTP ${this.status} · ${this.message}` : this.message
  }
}

let csrfToken = ''
let onUnauthorized: (() => void) | null = null

export function setCsrf(token: string) {
  csrfToken = token
}
export function setUnauthorizedHandler(f: (() => void) | null) {
  onUnauthorized = f
}

export interface RequestOptions {
  method?: 'GET' | 'POST'
  body?: unknown
  timeoutMs?: number
  signal?: AbortSignal
}

export async function request<T>(path: string, opts: RequestOptions = {}): Promise<T> {
  const controller = new AbortController()
  const ms = opts.timeoutMs ?? 10000
  const timer = setTimeout(() => controller.abort(new DOMException('timeout', 'TimeoutError')), ms)
  const method = opts.method ?? 'GET'
  const headers: Record<string, string> = {}
  if (opts.body !== undefined) headers['Content-Type'] = 'application/json'
  if (method !== 'GET' && csrfToken) headers['X-CSRF-Token'] = csrfToken
  let res: Response
  let text: string
  try {
    res = await fetch(path, { method, headers, body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined, signal: opts.signal ?? controller.signal, credentials: 'same-origin', cache: 'no-store' })
    text = await res.text()
  } catch {
    if (controller.signal.aborted) throw new ApiError('timeout', `No response within ${ms / 1000} s`, path)
    throw new ApiError('network', 'Cannot reach the gateway', path)
  } finally {
    clearTimeout(timer)
  }
  let data: unknown = null
  if (text) {
    try {
      data = JSON.parse(text)
    } catch {
      if (res.ok) throw new ApiError('parse', 'Response was not valid JSON', path, res.status)
    }
  }
  if (res.ok) return data as T
  if (res.status === 401 && !path.startsWith('/auth/login')) onUnauthorized?.()
  const msg = data && typeof data === 'object' && 'error' in data ? String((data as { error: unknown }).error) : text.trim() || res.statusText
  throw new ApiError('http', msg, path, res.status)
}

export function errorSummary(err: unknown): string {
  if (err instanceof ApiError) return err.summary
  if (err instanceof Error) return err.message
  return String(err)
}
