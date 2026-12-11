# Legacy v1 documentation

Everything in this folder describes **v1** (PhoenixMesh with the `/api/state` API, committed demo seeds, optional TLS, simulated fault injection, the Next.js dashboard). None of it describes the code on this branch, and several of its claims are exactly what the v2 security review found to be wrong (see [../design/ARCHITECTURE_REVIEW.md](../design/ARCHITECTURE_REVIEW.md)).

It is kept, not deleted, so the history of the design stays readable. For v2 use:

- [../../README.md](../../README.md) — setup and running
- [../../SECURITY.md](../../SECURITY.md) — security model and residual risks
- [../design/](../design/) — ARCHITECTURE_V2, THREAT_MODEL_V2, ACCEPTANCE_CHECKLIST
- [../DEMO.md](../DEMO.md), [../OPERATOR_GUIDE.md](../OPERATOR_GUIDE.md), [../API.md](../API.md), [../COMPLETION_REPORT.md](../COMPLETION_REPORT.md)

| Moved from | To |
|---|---|
| `backend/ARCHITECTURE.md`, `DEMO.md`, `SECURITY.md`, `TASKS.md`, `THREAT_MODEL.md`, `README.md` | `./` (`README.md` as `backend-README.md`) |
| `backend/docs/*` | `backend-docs/` |
| `backend/tests/chaos/README.md`, `backend/tests/integration/README.md` | `backend-docs/chaos-tests.md`, `integration-tests.md` |
| `docs/API_INTEGRATION.md`, `FEATURES.md`, `LIMITATIONS.md`, `TESTING.md` (v1 console) | `console-v1/` |
| `tests/integration/test_live.py` and its README (drives the v1 API) | `live-test/` |
