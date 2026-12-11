import { afterEach, describe, expect, it, vi } from 'vitest'
import { ApiError, request, setCsrf, setUnauthorizedHandler } from '../../src/api/client'
import { eventSummary, eventTone } from '../../src/lib/events'

afterEach(() => vi.unstubAllGlobals())

const reply = (status: number, body: unknown) => vi.fn(async () => new Response(typeof body === 'string' ? body : JSON.stringify(body), { status }))

describe('client: real errors, never substitute data', () => {
  it('returns parsed JSON on 2xx', async () => {
    vi.stubGlobal('fetch', reply(200, { ok: 1 }))
    await expect(request('/api/v2/state')).resolves.toEqual({ ok: 1 })
  })
  it('throws ApiError with status and backend message on 403', async () => {
    vi.stubGlobal('fetch', reply(403, { error: 'not permitted' }))
    const e = await request('/api/v2/state').catch((x) => x)
    expect(e).toBeInstanceOf(ApiError)
    expect((e as ApiError).status).toBe(403)
    expect((e as ApiError).summary).toBe('HTTP 403 · not permitted')
  })
  it('signals session expiry on 401', async () => {
    const h = vi.fn()
    setUnauthorizedHandler(h)
    vi.stubGlobal('fetch', reply(401, { error: 'expired' }))
    await request('/api/v2/state').catch(() => undefined)
    expect(h).toHaveBeenCalledOnce()
    setUnauthorizedHandler(null)
  })
  it('sends the CSRF token only on state-changing requests', async () => {
    setCsrf('tok')
    const f = reply(200, {})
    vi.stubGlobal('fetch', f)
    await request('/api/v2/state')
    await request('/api/v2/sign-requests', { method: 'POST', body: {} })
    const calls = f.mock.calls as unknown as [string, RequestInit][]
    expect((calls[0][1].headers as Record<string, string>)['X-CSRF-Token']).toBeUndefined()
    expect((calls[1][1].headers as Record<string, string>)['X-CSRF-Token']).toBe('tok')
  })
  it('network failure is an error, not data', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => { throw new TypeError('down') }))
    await expect(request('/api/v2/state')).rejects.toMatchObject({ kind: 'network' })
  })
})

describe('event presentation uses only the event payload', () => {
  it('summarises transitions', () => {
    expect(eventSummary('EPOCH_TRANSITION', { incident_id: 'I', from: 'VOTING', to: 'AUTHORIZED', reason: 'r' })).toBe('I VOTING → AUTHORIZED · r')
    expect(eventTone('LAB_RESET')).toBe('violet')
  })
})
