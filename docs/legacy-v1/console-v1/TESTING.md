# Testing report

Everything below was executed in the build environment (Linux, Node 22.23.5,
Chrome, Go 1.24.7) on 10 Dec 2026. Nothing listed as passed was inferred.

## Environment and harness

- `backend/go.mod` needs **Go 1.26.6**. This environment has Go 1.24.7, and its network policy blocks `proxy.golang.org`, so neither the toolchain nor the Go modules could be downloaded.
- The backend was therefore compiled in a **harness**:
  - a copy of every `.go` file in `backend/` (all PhoenixMesh code is real and unmodified)
  - a temporary `go.mod` declaring `go 1.24`
  - stand-ins for four third-party packages: `go-libp2p`, `go-libp2p-pubsub`, `go-multiaddr` and `pgx/v5`
- The libp2p stand-in builds a host from the peer's real Ed25519 identity.
- The pubsub stand-in carries gossip as loopback UDP datagrams. Every received message still passes through PhoenixMesh's own `Mesh.consume` signature and replay validation, so the mesh links the console shows were produced by real validation.
- The harness is test infrastructure only and is **not** part of this deliverable.

## 1. Frontend build

```
cd frontend && npm run build      # tsc -b && vite build
```

- **Exit 0.** Strict TypeScript, no errors.
- Pages are code-split; the largest chunk is Recharts at 387 kB (110 kB gzip), loaded only by Security and Audit.
- No bundle-size warning.

## 2. Backend tests (harness)

```
go vet ./...                 → exit 0
go test -count=1 -v ./...    → exit 0
go test -count=1 -race ./... → exit 0, no data races
```

**Results:** 64 top-level tests and 103 subtests passed, with 0 failures and 1 skip.

- `TestLiveOllamaAnalyst` was skipped because it needs a running Ollama.
- **Packages that passed:**
  - `apps/ledger`, `cmd/phoenix`, `internal/httpx`
  - `phoenix/audit`, `phoenix/capsule`, `phoenix/coordinator`, `phoenix/crypto`, `phoenix/identity`, `phoenix/membership`, `phoenix/peer`, `phoenix/protocol`, `phoenix/quorum`, `phoenix/recovery`
  - `tests/e2e`, including `TestMTLSRecoveryWithProvisionedKeys` and `TestMTLSIdentityAndRouteEnforcement`
  - `tools/keygen`
- **Not compiled:** `phoenix/peer/mesh_test.go` and `phoenix/peer/gater_test.go`. They drive real libp2p hosts and peerstores.
- **`gofmt`:** 35 files are reported only because of CRLF line endings. With line endings normalised, 0 files differ.

## 3. Live integration (browser ↔ running backend)

**Setup:**
- The full backend ran in nine processes (coordinator, normal-iam, payment-api, ledger, five peers). They used the same ports, demo seeds and settings as `start-local.ps1`, with `PHOENIX_AUTO_RECOVERY=false`.
- The production build was served by `vite preview`.
- `tests/integration/test_live.py` drove Chrome and compared the UI against direct API calls.

**Result: 22 passed, 0 failed** (one complete run from a freshly started backend):

| # | Check |
|---|---|
| 1 | All seven pages render; the top navigation reaches each |
| 2 | Overview status values equal `GET /api/state` |
| 3 | Network: register rows, peer detail (public key) and link count equal the API |
| 4 | Security: capsule hash, witness count and audit public key equal the API |
| 5 | **Successful quorum:** declare plus 3 signatures; epoch ACTIVE, signers peer-1, peer-2 and peer-3 (UI and API agree); authorization hash shown |
| 6 | Vote after authorization is refused: `HTTP 409 · epoch not accepting votes` |
| 7 | A second declaration during an active epoch is refused: `HTTP 409 · active epoch already exists` |
| 8 | The ledger refuses a normal-IAM token while recovery covers it (`HTTP 403 · normal identity suspended`) |
| 9 | After IAM compromise, payment succeeds with a **recovery-epoch credential** (`HTTP 201`, subject `spiffe://…/recovery/<epoch>/payment-api`); the credential count is shown |
| 10 | Tampered workload: `workload attestation mismatch`; `ATTESTATION_FAILED` is audited |
| 11 | Simulations: replay → `REPLAY_ATTEMPT_REJECTED`, rogue peer → `ROGUE_ADMISSION_BLOCKED`, excess privilege → `PRIVILEGE_ESCALATION_BLOCKED` |
| 12 | Burn epoch: API `revocation_state=BURNED`; UI epoch and incident row show it |
| 13 | The automatic-recovery toggle flips the backend setting and back |
| 14 | **Unsuccessful quorum** (detailed below the table) |
| 15 | Declaring in safe mode is refused: `HTTP 409 · SAFE MODE: trusted quorum unavailable` |
| 16 | Incidents list every `INCIDENT_DECLARED` from the chain; the detection filter works |
| 17 | Restore peer-5 → `PEER_RESTORED`; reset → `DEMO_RESET`, quarantine cleared, epoch discarded |
| 18 | Replay with no epoch is refused (`HTTP 409`) and shown as refused |
| 19 | **Audit:** verify → `AUDIT CHAIN VALID`, HTTP 200; the downloaded log equals `GET /api/audit`; the type filter row count equals the API |
| 20 | The live SSE stream delivers new events to the event feed |
| 21 | At 390 px, no page overflows horizontally and the mobile navigation works |
| 22 | **Coordinator outage:** stale banner and disabled actions; a reload shows the "unavailable" screen; the console recovers when the coordinator returns |

How check 14 (the unsuccessful quorum) ran:
1. peer-1 was made to equivocate and was quarantined.
2. Its vote was refused with `HTTP 403 · voter lacks fresh eligible identity proof`.
3. peer-2 and peer-3 signed.
4. peer-5 was partitioned and peer-4 was made to equivocate, leaving two eligible peers and putting the coordinator into `SAFE_MODE`.
5. The votes from peer-4 and peer-5 were refused.
6. The epoch stayed `VOTING` at 2 of 3, and the Security page showed safe mode.

**Additional checks, run separately (all passed):**
- a build without `VITE_COORDINATOR_URL` shows the configuration screen
- the Simulation **Burn epoch** card produces `EPOCH_BURNED`, and the API reports `BURNED`
- with payment-api stopped, **Run payment** shows `Cannot reach http://127.0.0.1:8202` and no fallback

**Also exercised:**
- every simulation endpoint: compromise-iam, tamper-workload, excess-privilege, rogue-peer, replay-old-vote, kill-peer, restore-peer, burn-epoch, reset, and lab equivocation
- equivocation by an **authorized signer**: the peer was quarantined and the epoch revoked (`SIGNER_QUARANTINED`); checked through the API, then shown on Recovery
- the recovery-credential path after the normal token expired (`identity_source: RECOVERY_EPOCH`, ledger 201)

## 4. Not tested

See also `LIMITATIONS.md`.

- **Not run:**
  - a native Go 1.26.6 build
  - `mesh_test.go` and `gater_test.go`
  - libp2p gossip over the network
- Windows PowerShell scripts were not executed.
- Docker Compose was not run (Docker isn't available here), so these were not exercised:
  - the PostgreSQL ledger
  - OPA
  - the Compose ports 8080 and 8082
- The Ollama analyst was not run.
- The invalid-chain path of `/api/audit/verify` could not be triggered through the API.
- Browsers other than Chrome were not tested.

## Running the integration test yourself

See `tests/integration/README.md`.
