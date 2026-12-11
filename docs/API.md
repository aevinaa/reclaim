# Gateway API (used by the console)

Base URL `https://127.0.0.1:8443`. The console is served from the same origin. Every `/api/v2/*` call needs a session cookie (`__Host-reclaim`); every state-changing call also needs the `X-CSRF-Token` header (from the login response or `/auth/session`) and an allowed `Origin`. Responses are JSON; errors are `{"error": "…"}` with a real status (401 no session, 403 not permitted, 404, 409 conflict, 503 fail-closed).

The gateway checks the session and a **coarse** permission per route (unknown routes: 403), then forwards to the coordinator with a signed, role-free assertion bound to the method, path and body hash. The coordinator, peers, ledger and payment-api decide for themselves.

## Session

| Method and path | Body | Result |
|---|---|---|
| `POST /auth/login` | `{"username","password"}` | session info `{operator, display_name, roles, permissions, csrf_token, lab_mode, …}`; 401 wrong credentials; 429 locked (10 failures → 15 min, per account and per address) |
| `POST /auth/logout` | — | ends the session |
| `GET /auth/session` | — | session info, or 401 |
| `GET /healthz` | — | 204 (no session needed; used by the container health check) |

## Reading state

| Method and path | Permission | Returns |
|---|---|---|
| `GET /api/v2/state` | incident:view | quorum (eligible/total), SAFE MODE, lab mode, issuer trust summary, recent events, analyst (advisory, or `UNAVAILABLE`), `server_time` |
| `GET /api/v2/incidents` · `/api/v2/incidents/{id}` | incident:view | incidents with status history, declaration and approval, authorization hash, signers, per-peer vote errors, revocation tracks |
| `GET /api/v2/epochs/{id}` | incident:view | one epoch with its bundle summary |
| `GET /api/v2/peers` | peer:view | the manifest's peers: liveness, eligibility, quarantine reason, `mutual_links` (links confirmed by both ends' signed gossip), `eligible`, `safe_mode` |
| `GET /api/v2/capsule` | incident:view | EA-signed trust capsules, their witnesses and whether ≥ 3 peers witnessed them |
| `GET /api/v2/revocations` · `/api/v2/revocations/{hash}` | incident:view | revocation tracking: status list (`PENDING`, `EFFECTIVE AT LEDGER`, `EFFECTIVE (3-peer commit)`, `EFFECTIVE, BYZANTINE-TOLERANT`), acks, receipt with `trust_seq` and `fence_txn_seq` |
| `GET /api/v2/issuers` | incident:view | normal-IAM key IDs and their distrust status and receipt |
| `GET /api/v2/audit?…` · `/api/v2/audit/checkpoints` · `/api/v2/audit/export` | audit:read | audit events (paged), checkpoints with countersignatures, full export for `reclaim audit verify` |
| `POST /api/v2/audit/verify` | audit:verify | `VALID` / `INVALID` / `UNVERIFIED` with reasons, anchored checkpoint and unanchored tail |
| `GET /api/v2/events` | audit:read | Server-Sent Events: a change notification stream (the console re-reads state; it never trusts event payloads as state) |

## Signed actions (two calls each)

1. `POST /api/v2/sign-requests` with `{"action": …, "parameters": {…}}` → `{"action", "request": {domain, payload, payload_hash, short_code}, "block": "RECLAIM-SIGN-REQUEST-v2:…", "fields", "expires_at"}`. The coordinator builds the payload; the operator's permission for that action is checked here already (e.g. the initiator asking to approve: 403).
2. The operator signs the block with `reclaim sign` and the console submits `{"signing_request_hash": …, "signature_block": "RECLAIM-SIGNATURE-v2:…"}` to the action's endpoint.

| Action | `parameters` | Submit to | Permission |
|---|---|---|---|
| `declare` | `summary`, `incident_type`, `requests_recovery`, optional `evidence_hashes`, `permissions`, `credential_ttl_seconds`, `epoch_lifetime_seconds` | `POST /api/v2/incidents` | incident:declare (+ recovery:initiate when requesting recovery) |
| `approve` | `incident_id` | `POST /api/v2/incidents/{id}/approve` | recovery:approve, and not the initiator |
| `reject` | `incident_id`, `reason` | `POST /api/v2/incidents/{id}/reject` | recovery:approve |
| `revoke` | `epoch_id`, `reason` | `POST /api/v2/epochs/{id}/revoke` | recovery:revoke |
| `issuer-compromise` | `kid`, `reason`, optional `evidence_hashes` | `POST /api/v2/issuers/{kid}/compromise` | issuer:declare-compromise |

## Other actions

| Method and path | Permission | Effect |
|---|---|---|
| `POST /api/v2/payment-test` `{"amount_cents": n}` | payment:test (checked again by payment-api from its own directory copy) | payment-api performs one real ledger transaction with the credential it holds (normal token first, then the recovery credential) and returns every attempt with the ledger's unmodified answer |
| `POST /api/v2/lab/{scenario}` | simulation:run, **lab mode only** (404 otherwise) | one of `compromise-iam`, `tamper-workload`, `excess-privilege`, `rogue-peer`, `replay-old-vote`, `peer-offline`, `peer-online`, `byzantine-equivocation`, or `reset`; every effect is `simulated: true` |
