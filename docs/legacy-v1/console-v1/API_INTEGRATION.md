# API integration

All HTTP goes through one layer in `frontend/src/api/`:

| File | Role |
|---|---|
| `config.ts` | Reads `VITE_COORDINATOR_URL`, `VITE_PAYMENT_URL` and `VITE_POLL_INTERVAL_MS`. It has no hard-coded fallback host. |
| `client.ts` | `request()` is the only `fetch` call. It adds a timeout and parses JSON. It turns the backend error envelope `{"ok":false,"error":"…"}` into an `ApiError` that carries the real status and message. |
| `types.ts` | TypeScript mirrors of the Go structs and handler responses. Each one names its source file. |
| `coordinator.ts` | One function per coordinator route. |
| `payment.ts` | `POST /api/pay` on payment-api. |
| `BackendProvider.tsx` | Polls `/api/state`, reads `/api/audit`, subscribes to `/api/events` (SSE), and exposes `refresh()`. |
| `useOperation.ts` | Runs one operation, records the backend's own answer, then refreshes. |

## Endpoint ↔ UI map

Every route the coordinator registers (`phoenix/coordinator/server.go`, `State.Handler`):

| Method & path | Used by | Notes |
|---|---|---|
| `GET /healthz` | Not used by the UI; documented for checks | |
| `GET /api/state` | Every page (polled every `VITE_POLL_INTERVAL_MS`) | Peers, epoch, capsule, mesh links and nodes, trust evidence, automation, analyst |
| `GET /api/events` | Event feed (bell), and triggers a refresh | Server-sent events, event name `security` |
| `GET /api/audit` | Overview figures, Incidents, Recovery (credential count), Security, Audit | The full chain and the audit public key |
| `POST /api/audit/verify` | Security, Audit: **Verify chain** | 200 `{valid:true}`; a 409 `{valid:false}` is shown as invalid |
| `GET /metrics` | Security: counters chart | Prometheus text, parsed |
| `GET /api/epoch/authorization` | Recovery: signed authorization | Called only while an epoch exists (otherwise the backend answers 404) |
| `POST /api/recovery/declare` | Recovery: **Request recovery**; Incidents: **Declare incident** | 201 with the new epoch |
| `POST /api/recovery/vote/{peer}` | Recovery: **Request** for each peer | The coordinator asks the peer to verify and sign |
| `POST /api/actions/compromise-iam` | Simulation | |
| `POST /api/actions/tamper-workload` | Simulation | |
| `POST /api/actions/excess-privilege` | Simulation | |
| `POST /api/actions/rogue-peer` | Simulation | |
| `POST /api/actions/replay-old-vote` | Simulation | 409 when no vote exists to replay |
| `POST /api/actions/kill-peer` | Simulation, Network (peer-5) | The backend wires this to peer-5 only |
| `POST /api/actions/restore-peer` | Simulation, Network (peer-5) | |
| `POST /api/actions/burn-epoch` | Recovery, Simulation | Asks for confirmation first |
| `POST /api/actions/reset` | Simulation: **Reset environment** | Asks for confirmation first |
| `POST /api/autonomy/toggle` | Recovery: automatic recovery | |
| `POST /api/lab/equivocate/{peer}` | Simulation, Network | Needs `PHOENIX_LAB=true` on the peer |
| `POST /internal/peer-message` | Not used: peer-to-coordinator only | |
| `POST {payment}/api/pay` | Recovery: **Run payment** | The ledger's status code (201 or 403) is shown as returned |

## Data rules

- **No fallbacks.** If a request fails, the previous response stays on screen, marked stale and timestamped, and actions are disabled. If nothing has loaded yet, the "coordinator unavailable" screen is shown.
- **No invented success.** Operation results are built only from the response: the returned epoch ID, the peer's accepted vote, the lab message. Refusals show the HTTP status and the backend's error text unchanged, for example `HTTP 409 · SAFE MODE: trusted quorum unavailable`.
- **Refresh after every change.** `useOperation` calls `refresh()` after each state-changing request, whether it succeeded or failed. The SSE stream also triggers a refresh whenever the coordinator appends an audit event.
- **Derived views say so.** The backend has no incident store. "Incidents" are `INCIDENT_DECLARED` events plus every later event with the same `incident_id`. Detection "class" (Critical/Warning) is this console's grouping of event types; the backend assigns no severity. Overview figures (incidents declared, quorum rate, mean time to quorum) are computed from audit timestamps.
