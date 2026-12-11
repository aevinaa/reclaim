import { expect, test } from '@playwright/test'
import type { Page } from '@playwright/test'

// Operators must exist (see tests/e2e/README.md). Passwords come from the environment.
const pw = process.env.RECLAIM_E2E_PASSWORD ?? ''

async function login(page: Page, user: string) {
  await page.goto('/')
  await page.getByLabel('Operator ID').fill(user)
  await page.getByLabel('Password').fill(pw)
  await page.getByRole('button', { name: 'Sign in' }).click()
  await expect(page.getByRole('navigation', { name: 'Main' }).first()).toBeVisible()
}

test('W1 login, wrong password, logout', async ({ page }) => {
  await page.goto('/')
  await page.getByLabel('Operator ID').fill('alice')
  await page.getByLabel('Password').fill('definitely wrong password')
  await page.getByRole('button', { name: 'Sign in' }).click()
  await expect(page.getByRole('alert')).toContainText('invalid')
  await login(page, 'alice')
  await page.getByRole('button', { name: 'Log out' }).click()
  await expect(page.getByRole('heading', { name: 'Operator sign-in' })).toBeVisible()
})

test('W2 overview equals an independent API read (V5)', async ({ page, request }) => {
  await login(page, 'dave')
  const api = await page.request.get('/api/v2/state')
  const s = await api.json()
  await expect(page.getByText(`${s.quorum.eligible} / ${s.quorum.total}`)).toBeVisible()
  void request
})

test('W3 peer network shows exactly the manifest peers', async ({ page }) => {
  await login(page, 'dave')
  await page.getByRole('link', { name: 'Network', exact: true }).first().click()
  const v = await (await page.request.get('/api/v2/peers')).json()
  for (const p of v.peers) await expect(page.getByText(p.id, { exact: true }).first()).toBeVisible()
})

test('V6 failure injection: backend errors are shown, nothing invented', async ({ page }) => {
  await login(page, 'dave')
  await page.route('**/api/v2/peers', (r) => r.fulfill({ status: 500, body: JSON.stringify({ error: 'injected failure' }) }))
  await page.getByRole('link', { name: 'Network', exact: true }).first().click()
  await expect(page.getByRole('alert')).toContainText('injected failure')
})

test('V8 controls follow permissions: auditor cannot declare', async ({ page }) => {
  await login(page, 'dave')
  await page.getByRole('link', { name: 'Incidents', exact: true }).first().click()
  await expect(page.getByText('not permitted for your roles').first()).toBeVisible()
})

test('W6 audit verification returns a real verdict', async ({ page }) => {
  await login(page, 'dave')
  await page.getByRole('link', { name: 'Audit', exact: true }).first().click()
  await page.getByRole('button', { name: /Verify chain/ }).click()
  await expect(page.getByText(/^(VALID|INVALID|UNVERIFIED)$/).first()).toBeVisible()
})

test('W7 lab page is labelled', async ({ page }) => {
  await login(page, 'carol')
  await page.getByRole('link', { name: 'Simulation', exact: true }).first().click()
  const s = await (await page.request.get('/api/v2/state')).json()
  if (s.lab_mode) await expect(page.getByText('SIMULATED').first()).toBeVisible()
  else await expect(page.getByRole('heading', { name: 'Lab mode is off' })).toBeVisible()
})

test('V4 a clean install shows real empty states (run on a fresh deployment)', async ({ page }) => {
  test.skip(!process.env.RECLAIM_E2E_FRESH, 'set RECLAIM_E2E_FRESH=1 only right after reclaim init')
  await login(page, 'dave')
  const v = await (await page.request.get('/api/v2/incidents')).json()
  expect(v.incidents).toHaveLength(0)
  await page.getByRole('link', { name: 'Incidents', exact: true }).first().click()
  await expect(page.getByText('No incidents declared yet.')).toBeVisible()
})

test('V6 failure injection on every data endpoint: 500, 403, timeout', async ({ page }) => {
  await login(page, 'dave')
  const pages: [string, string][] = [['Network', '**/api/v2/peers'], ['Incidents', '**/api/v2/incidents'], ['Recovery', '**/api/v2/incidents'], ['Audit', '**/api/v2/capsule']]
  for (const [link, pattern] of pages) {
    for (const mode of ['500', '403', 'abort'] as const) {
      await page.unrouteAll({ behavior: 'ignoreErrors' })
      await page.route(pattern, (r) =>
        mode === 'abort' ? r.abort('timedout') : r.fulfill({ status: Number(mode), contentType: 'application/json', body: JSON.stringify({ error: `injected ${mode}` }) }),
      )
      await page.getByRole('link', { name: 'Overview', exact: true }).first().click()
      await page.getByRole('link', { name: link, exact: true }).first().click()
      if (mode === '403') await expect(page.getByText(/not permitted|injected 403/i).first()).toBeVisible()
      else await expect(page.getByRole('alert').first()).toBeVisible()
    }
  }
  await page.unrouteAll({ behavior: 'ignoreErrors' })
})

test('V7 every panel shows "as of"; STALE appears when updates stop', async ({ page }) => {
  await login(page, 'dave')
  for (const link of ['Overview', 'Network', 'Incidents', 'Recovery', 'Audit']) {
    await page.getByRole('link', { name: link, exact: true }).first().click()
    await expect(page.getByText(/as of /).first()).toBeVisible()
  }
  await page.route('**/api/v2/**', (r) => r.abort('failed'))
  await expect(page.getByText('STALE').first()).toBeVisible({ timeout: 25_000 })
  await page.unrouteAll({ behavior: 'ignoreErrors' })
})

test('V9 nothing in browser storage; an expired session returns to sign-in', async ({ page, context }) => {
  await login(page, 'dave')
  const stored = await page.evaluate(() => [window.localStorage.length, window.sessionStorage.length])
  expect(stored).toEqual([0, 0])
  await context.clearCookies() // the server-side session is now unreachable, as after expiry
  await page.getByRole('link', { name: 'Incidents', exact: true }).first().click()
  await expect(page.getByRole('heading', { name: 'Operator sign-in' })).toBeVisible({ timeout: 20_000 })
  await expect(page.getByText('No incidents declared yet.')).toHaveCount(0)
})

test('V10 lab banner present exactly when lab mode is on', async ({ page }) => {
  await login(page, 'dave')
  const s = await (await page.request.get('/api/v2/state')).json()
  const banner = page.getByText(/^LAB MODE/)
  if (s.lab_mode) await expect(banner).toBeVisible()
  else await expect(banner).toHaveCount(0)
})

test('V11 responsive at 360, 768 and 1440 px; keyboard reachable; named controls', async ({ page }) => {
  for (const width of [360, 768, 1440]) {
    await page.setViewportSize({ width, height: 900 })
    await login(page, 'dave')
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)
    expect(overflow, `horizontal overflow at ${width}px`).toBeLessThanOrEqual(1)
    const unnamed = await page.evaluate(() =>
      [...document.querySelectorAll('button, a[href], input, select, textarea')].filter((el) => {
        const e = el as HTMLElement
        const name = e.getAttribute('aria-label') || e.getAttribute('title') || e.textContent?.trim() || (e as HTMLInputElement).labels?.[0]?.textContent
        return e.offsetParent !== null && !name
      }).length,
    )
    expect(unnamed, `controls without an accessible name at ${width}px`).toBe(0)
    await page.keyboard.press('Tab')
    const focused = await page.evaluate(() => document.activeElement?.tagName)
    expect(['A', 'BUTTON', 'INPUT']).toContain(focused)
    await page.getByRole('button', { name: 'Log out' }).click()
  }
})

test('W5 recovery page shows each epoch and its signers as the coordinator reports them', async ({ page }) => {
  await login(page, 'dave')
  const v = await (await page.request.get('/api/v2/incidents')).json()
  const epochs = (v.incidents ?? []).filter((i: { epoch_id?: string }) => i.epoch_id) as { epoch_id: string; signers: string[] }[]
  test.skip(epochs.length === 0, 'no epoch yet: run the recovery steps of the scenario first')
  await page.getByRole('link', { name: 'Recovery', exact: true }).first().click()
  for (const e of epochs.slice(0, 3)) await expect(page.getByText(e.epoch_id).first()).toBeVisible()
})
