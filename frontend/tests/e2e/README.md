# Console end-to-end tests (Playwright)

Run against the real local profile:

1. `scripts/start-local.sh --lab` (or `scripts\start-local.ps1 -Lab`)
2. Enrol `alice` (RecoveryOperator), `bob` (RecoveryApprover), `carol` (SecurityAnalyst) and `dave` (Auditor) with the same password, then `export RECLAIM_E2E_PASSWORD=<it>`.
3. `npx playwright install chromium && npm run e2e`

The signing steps (declare/approve/revoke) need `reclaim sign` and are covered by the Go system test `backend/tests/system`.
