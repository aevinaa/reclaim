import { defineConfig } from '@playwright/test'

// End-to-end tests against the REAL system profile (gateway on https://127.0.0.1:8443).
// Start it first (scripts/start-local.* --lab) and enrol the operators listed in tests/e2e/README.md.
export default defineConfig({
  testDir: 'tests/e2e',
  timeout: 120_000,
  use: { baseURL: process.env.RECLAIM_URL ?? 'https://127.0.0.1:8443', ignoreHTTPSErrors: true },
  workers: 1,
})
