# Missing capabilities and limitations

## Operations the backend does not support

The console does not offer these, or says so where they would naturally appear.

| Requested in the design or brief | Status |
|---|---|
| "Report incident" with free text, type or severity | **Not supported.** `POST /api/recovery/declare` takes no body and records a fixed reason ("Primary IAM unavailable or untrusted"). The console offers **Declare incident** instead. |
| Incident severity / incident registry | **Not in the backend.** Incidents are derived from `INCIDENT_DECLARED` audit events. Critical/Warning is the console's grouping of event types and is labelled as such. |
| "Complete" recovery step | **No such backend state.** An epoch ends by expiring (10 min), being burned, being revoked (a signer was quarantined) or a demo reset. The stepper's last step is "Closed", showing whichever of these happened. |
| Partition or fail an arbitrary peer | **Only peer-5.** `kill-peer` and `restore-peer` are hard-wired to peer-5 in `server.go`. Any peer can be made to equivocate (`/api/lab/equivocate/{peer}`). |
| Issue a recovery credential from the console | **Not offered, by design.** `POST /api/credentials` is the workload's attestation request: the caller presents the workload's image digest and config hash. The console exercises it the real way through payment-api (**Run payment**) instead of impersonating the workload. |
| User accounts, avatar, operator identity | **None.** The backend has no users; actions are recorded as `demo-operator`, `operator` or `attack-lab`. The design's "AD" avatar was left out rather than invented. |
| Uptime and historical figures beyond the process lifetime | **Not available.** The coordinator keeps all state and the audit chain in memory. A restart clears history, and the console shows the new, shorter history. |
| Client-side audit verification | **Not implemented.** Verification is done by the coordinator (`/api/audit/verify`). The download contains everything needed to verify offline. |
| Exercising an invalid audit chain from the UI | **Not reachable.** No API can tamper with the in-memory chain, so only the "valid" path was exercised end to end. The 409 path is handled in code. |

## Security limitations

These come from the backend, which this work did not change.

- **No authentication or authorization on `/api` routes.** Anyone who can reach the coordinator can declare, vote, burn, reset and inject faults. CORS is `*`. Keep the backend on loopback or a trusted network.
- **The browser console requires `PHOENIX_TLS_MODE=off`.** In `mtls` mode every service, the coordinator included, requires a client certificate from the service CA (`RequireAndVerifyClientCert`), so a normal browser cannot connect. A gateway that terminates browser TLS and holds a service certificate would be needed; there isn't one.
- **Demo-only backend.** It refuses `PHOENIX_DEMO=false` because threshold issuer signing, hardware attestation and durable state are not implemented. Demo keys are deterministic.
- `VITE_*` values are compiled into the browser bundle. They must never hold secrets; they hold only URLs.

## Testing limitations

Details are in `TESTING.md`.

- **Go 1.26.6 is not installed here, and the Go module proxy was blocked.** The backend was compiled with Go 1.24.7 in a harness that replaces four third-party packages (go-libp2p, go-libp2p-pubsub, go-multiaddr, pgx). Gossip travelled over loopback UDP instead of libp2p, and peer messages were still validated by PhoenixMesh's own code. `phoenix/peer/mesh_test.go` and `gater_test.go` need real libp2p and were not run.
- **Not executed:**
  - the Windows `.ps1` scripts
  - Docker Compose
  - the PostgreSQL ledger and the OPA policy path (the local launcher uses an in-memory ledger and embedded policy)
  - the Ollama analyst
- `scripts/start-backend.sh` was run with the harness binary and with the libp2p bootstrap list empty. Its default bootstrap list is copied from `start-local.ps1` but was not exercised against real libp2p.
- Browser tests ran in Chrome on Linux only.
