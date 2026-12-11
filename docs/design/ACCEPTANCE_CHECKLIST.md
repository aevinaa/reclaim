# RECLAIM v2 — Implementation acceptance checklist

Companion to `ARCHITECTURE_V2.md` (revision 3, final) and `THREAT_MODEL_V2.md` (revision 3, final). Section references (§) are to the architecture document unless stated otherwise.

**How to read this checklist:**
- The work is **complete** only when every item passes in the evidence form stated.
- A phase (S0–S12) is complete when the items tagged with that phase pass.
- An item that could not be run is reported **NOT EXECUTED**, with the reason. It is never reported as passed.

**Evidence tags:**

| Tag | Meaning | Where it runs |
|---|---|---|
| `[U]` | Go unit test | `go test ./...` |
| `[P]` | Rego policy test | `go test` (OPA tester) and `opa test` |
| `[C]` | Component or adversarial test (incl. failpoints, `-race`) | `go test -race [-tags failpoints]` |
| `[SP]` | System test, real OS processes | `go test -tags system ./tests/system` on Linux; **(W)** = also on Windows |
| `[SC]` | System test, real containers | `tests/compose` on a Docker host or in CI |
| `[FE]` | Frontend test (Vitest or Playwright against the real system profile) | `frontend/tests` |
| `[R]` | Release pipeline check | `release.yml` + the maintainer's machine |
| `[D]` | Inspection of documents, code or the repository, with the file and line recorded | report |
| `[E2E n]` | Step *n* of the end-to-end scenario (Part B) | both profiles |

**Report rule.** For every item the final report gives:
- PASS, FAIL or NOT EXECUTED
- the command or test name
- the platform and the toolchain version
- the date

Results from stand-in libraries never count as evidence (decision 4).

---

## Part A — Checklist

### A. Repository, build and toolchain

| ID | Requirement | Evidence | Phase |
|---|---|---|---|
| A1 | Work happens on branch `security-architecture-hardening`, branched from `live`. `live` and `frontend` are unchanged and nothing is force-pushed | `[D]` `git log`, `git branch -v` | S0 |
| A2 | The previously untracked docs are committed; no file is deleted without a reason in the commit message | `[D]` | S0 |
| A3 | No private key, seed or secret is in any tracked file; the secret-scanning CI step passes | `[D]` `[R]` | S0 |
| A4 | One Go version everywhere: `go.mod`, the Dockerfile builder image (pinned by digest), CI and releases | `[D]` | S1 |
| A5 | `go build ./...` and `go vet ./...` succeed with the **real** modules from `proxy.golang.org` and checksums from `sum.golang.org` | `[D]` build log with the module list | S1 |
| A6 | `go test -race ./...` passes | `[U]` `[C]` | every phase |
| A7 | The frontend builds (`npm ci && npm run build`) with no type errors | `[FE]` | S10 |
| A8 | The legacy Next.js dashboard is not built or started by Compose or any launcher; its directory is kept and marked legacy | `[D]` | S9 |

### B. Initialization and key management

| ID | Requirement | Evidence | Phase |
|---|---|---|---|
| B1 | `reclaim init` generates every key in §5.1 with `crypto/rand`; no two runs produce the same key | `[U]` `[SP]` | S1 |
| B2 | `reclaim init` refuses to overwrite an existing `secrets/` directory | `[U]` | S1 |
| B3 | Private files are `0600` (Linux) or limited to the current user's ACL (Windows, verified by the tool) | `[SP]` (W) | S1 |
| B4 | No private key is printed or logged, by any command or service, in any log | `[C]` (log scan) `[SP]` | S1 |
| B5 | `DeterministicKey` and the committed demo seeds are absent from every runtime path; they exist only in `_test.go` | `[D]` `[U]` (build tag check) | S1 |
| B6 | Keys derived from the old public labels are rejected everywhere: peer votes, IAM tokens, audit signatures | `[SP]` `[SC]` | S1 |
| B7 | Each service receives **only its own** secrets: Compose `secrets:` per service; local launchers pass only that service's directory | `[D]` `[SC]` `[SP]` | S1 |
| B8 | Every service refuses to start on: a missing key, bad permissions, a key not matching the manifest, a bad EA signature, a manifest version rollback | `[SP]` (one case each) | S1 |
| B9 | `reclaim ea` operations (§5.3) produce versioned, EA-signed documents; every change is audited with the document hash | `[U]` `[SP]` | S1, S4 |
| B10 | Peer key rotation, revocation and replacement work; a vote from the old key is rejected | `[SP]` | S1 |
| B11 | The EA key is never mounted into any service | `[D]` (Compose, launchers) | S1 |

### C. Transport and service identity

| ID | Requirement | Evidence | Phase |
|---|---|---|---|
| C1 | Every service port is mTLS (TLS 1.3, client certificate required); no plaintext listener exists | `[SP]` `[SC]` (port scan + handshake) | S1 |
| C2 | `PHOENIX_TLS_MODE=off`, `PHOENIX_DEMO` and every fallback are gone | `[D]` | S1 |
| C3 | Per-route caller rules (§16.2–16.4) hold: each route accepts only its listed identities, everything else gets 403 | `[C]` (table-driven, every route × every identity) | S1, S3 |
| C4 | Anonymous requests are rejected on every port | `[SP]` `[SC]` | S1 |
| C5 | Compose networks are as in §14: peers not on `business` or `edge`; only the gateway publishes a host port | `[SC]` `[D]` | S9 |

### D. Gateway, sessions and human RBAC

| ID | Requirement | Evidence | Phase |
|---|---|---|---|
| D1 | HTTPS on `:8443` with the console certificate | `[SP]` `[SC]` | S3 |
| D2 | Login against the EA directory (PBKDF2 verifier); throttling and 15-min lockout after 10 failures | `[C]` `[FE]` | S3 |
| D3 | Session cookie `__Host-reclaim; Secure; HttpOnly; SameSite=Strict`; 15-min idle and 8-h absolute timeouts; ID rotated at login | `[C]` `[FE]` | S3 |
| D4 | CSRF token and `Origin` check on every state-changing request | `[C]` | S3 |
| D5 | CSP with no inline script; `frame-ancestors 'none'` | `[FE]` (headers) | S3 |
| D6 | Session assertions carry no roles. The coordinator checks identity, signature, expiry, nonce, request binding and the operator in its **own** directory | `[C]` (one test per check) | S3 |
| D7 | An assertion with injected roles is ignored and logged as an anomaly; the operator's real permissions apply | `[C]` `[SP]` | S3 |
| D8 | Every cell of the RBAC matrix (§6.1) is enforced; R1–R6 hold | `[P]` (one test per cell and rule) | S3, S4 |
| D9 | An Auditor can't write anything; an Admin can't initiate, approve or bypass quorum; a directory giving one person both Operator and Approver is rejected | `[P]` `[C]` | S3 |
| D10 | Unknown routes are denied (403) | `[P]` `[C]` | S3 |
| D11 | The browser and gateway never receive operator, peer, service, issuer, audit or EA private keys (no API returns key material) | `[C]` (response scan) `[D]` | S3 |

### E. Operator signing (`reclaim sign`)

| ID | Requirement | Evidence | Phase |
|---|---|---|---|
| E1 | `reclaim sign init` creates an encrypted key (PBKDF2-SHA256 600k → AES-256-GCM) and prints only the public key and fingerprint | `[U]` | S4 |
| E2 | The tool has no listener, URL handler or network access (no socket syscalls in the signer path) | `[U]` `[D]` | S4 |
| E3 | It decodes and re-canonicalizes the request itself and recomputes the hash | `[U]` | S4 |
| E4 | It refuses: unknown domains, missing fields, expired requests, lifetimes > 10 min, scope outside the trust config, self-approval, non-interactive confirmation, a wrong typed incident ID | `[U]` (one per case) | S4 |
| E5 | It shows every field listed in §6.5 step 4, in local time and UTC | `[U]` (golden output) | S4 |
| E6 | Its output contains only `{domain, payload_hash, operator_id, key_fingerprint, signature}` | `[U]` | S4 |
| E7 | A signature for one action or domain is rejected for any other | `[C]` | S4 |
| E8 | Every signing-domain pair is checked for cross-acceptance (§16.5) | `[U]` | S1, S4 |

### F. Release integrity

| ID | Requirement | Evidence | Phase |
|---|---|---|---|
| F1 | Release binaries are reproducible: the CI hash equals the hash from the maintainer's build | `[R]` | S4, S12 |
| F2 | `SHA256SUMS` is signed with the offline release key; `ssh-keygen -Y verify` succeeds with the published `allowed_signers` | `[R]` `[D]` | S4, S12 |
| F3 | The verification commands in §6.6 work on Linux, macOS and Windows | `[R]` `[D]` | S12 |
| F4 | No release binary contains failpoints, lab double-vote code or the fixture canary | `[R]` | S9, S12 |
| F5 | The release-key fingerprint is in the README, in `RELEASE_KEY.pub` and in the EA trust config | `[D]` | S4 |

### G. Real failure handling

| ID | Requirement | Evidence | Phase |
|---|---|---|---|
| G1 | Peer crash → quorum continues with 4; restart → state reloaded, no conflicting vote | `[SP]` (W) `[SC]` | S9 |
| G2 | Two peers down → still authorizes with exactly 3; three down → SAFE MODE, nothing authorizes | `[SP]` `[SC]` | S9 |
| G3 | Partition {4,5}: the majority authorizes, the minority can't; gossip resumes on heal (`reclaim relay` locally; `docker network disconnect` in Compose) | `[SP]` (W) `[SC]` | S9 |
| G4 | Coordinator crash and restart → epochs reload; ACTIVE becomes `ISSUER_LOST` | `[SP]` `[SC]` | S9 |
| G5 | Byzantine peer (lab build) → equivocation proof, both epochs revoked, peer quarantined | `[SP]` `[SC]` | S9 |
| G6 | Clock skew > 30 s on one peer → its statements are invalid; fail closed if too few remain | `[C]` | S5 |
| G7 | OPA bundle corrupted → deny everywhere; the service refuses to start on a hash mismatch | `[C]` `[SP]` | S3 |
| G8 | The UI never triggers real faults (the gateway has no Docker socket or process control) | `[D]` | S9 |

### H. Peers (each of the five)

| ID | Requirement | Evidence | Phase |
|---|---|---|---|
| H1 | Each peer has its own identity key, TLS key, state directory and process or container | `[D]` `[SP]` `[SC]` | S1, S2 |
| H2 | Peers witness only EA-provenanced, unexpired, policy-valid capsules whose hash they computed themselves | `[C]` | S4 |
| H3 | Before voting, a peer verifies: the manifest, both operator signatures, roles from the directory, R1, `recovery.rego`, the witnessed capsule, the lifetime, and no conflicting live authorization | `[C]` (one negative case each) | S4, S5 |
| H4 | One live authorization per peer, enforced from durable state across restarts | `[C]` `[SP]` | S2, S5 |
| H5 | A vote is fsynced before it is signed; after a restart the same vote is re-sent identically | `[C]` `[SP]` | S2 |
| H6 | A peer refuses to vote while it has seen a newer manifest it hasn't loaded | `[C]` | S5 |
| H7 | `/admin/offline`, `/admin/online` and `/lab/equivocate` are absent outside lab mode | `[C]` | S3 |
| H8 | Peers answer nonce-bound status only to `ledger-service`, signed in `peer/status`, and include the full ERs | `[C]` | S5 |

### I. Real peer-to-peer communication

| ID | Requirement | Evidence | Phase |
|---|---|---|---|
| I1 | Peers communicate through real libp2p (Noise, GossipSub) with the real modules, between separate processes or containers | `[SP]` `[SC]` (packet or connection evidence + logs) | S5 |
| I2 | The membership gater rejects a non-registered `libp2p_id` | `[SP]` | S5 |
| I3 | Every gossip type in §8.1 is signed and rejected on: a bad signature, an unknown or revoked sender, a replayed `seq`, skew > 30 s, a duplicate nonce, size > 32 KB | `[C]` (one per check) | S5 |
| I4 | Conflicting proposals produce `CONFLICT`; double votes produce an `EQUIVOCATION_PROOF` that every component verifies | `[C]` `[SP]` | S5 |
| I5 | The settling time (1 s) and rules 1–2 of §8.2 hold under parallel proposals | `[C]` | S5 |
| I6 | Mesh links shown in the UI come only from mutually signed gossip (a self-reported link isn't enough) | `[C]` `[FE]` | S5, S10 |

### J. Coordinator

| ID | Requirement | Evidence | Phase |
|---|---|---|---|
| J1 | It cannot build a signable authorization without a valid declaration and a different approver | `[C]` | S4 |
| J2 | It activates only with 3 distinct valid votes, each counted against the **current** manifest | `[C]` | S5 |
| J3 | Every status change goes through `recovery.Transition`; a source scan finds no direct `Status` assignment | `[U]` | S8 |
| J4 | It never holds the OPA call (or any network call) under the state lock | `[C]` `[D]` | S3 |
| J5 | Automatic incident declaration is removed; automatic vote collection after approval remains | `[C]` | S4 |
| J6 | UNVERIFIED trust evidence leads to `SUSPECT`, not OFFLINE | `[U]` | S8 |
| J7 | `reset` exists only in lab mode and never changes membership, quarantine or revocation | `[C]` | S8 |

### K. Recovery lifecycle

| ID | Requirement | Evidence | Phase |
|---|---|---|---|
| K1 | Every legal edge in §7.1 works and every illegal edge is refused | `[U]` (exhaustive) | S8 |
| K2 | A declaration expires after 15 min; an expired approval can't start voting | `[U]` `[C]` | S4 |
| K3 | 2 votes don't authorize; 3 do; duplicate, invalid, quarantined, stale and wrong-epoch votes don't count | `[C]` | S5 |
| K4 | The authorization hash binds every field in §7.2 "Bindings" | `[U]` | S4 |
| K5 | A coordinator restart while ACTIVE leads to `ISSUER_LOST` (no new credentials) | `[SP]` `[SC]` | S2, S8 |
| K6 | Terminal states are final; a new recovery needs a new declaration, approval and epoch ID | `[U]` | S8 |

### L. Credentials and workloads

| ID | Requirement | Evidence | Phase |
|---|---|---|---|
| L1 | Issuance requires all conditions in §9.4; each missing condition is refused | `[C]` | S6 |
| L2 | Tokens carry `cnf.x5t#S256`; the ledger rejects a token presented with another certificate | `[C]` `[SP]` | S6 |
| L3 | TTL ≤ 120 s and ≤ epoch expiry; JWT skew ±30 s | `[U]` | S6 |
| L4 | Permissions = role ∩ token ∩ capsule ∩ epoch scope; a token claiming more is rejected, not trimmed | `[P]` `[C]` | S6 |
| L5 | ReadOnlyService can't write; PaymentService can't reach admin routes | `[P]` `[C]` | S6 |
| L6 | `POST /v2/pay` performs one real ledger transaction for caller `gateway` only, after payment-api verifies the session assertion and resolves `payment:test` from its own directory copy, with the operator-given amount, and returns the ledger's real response | `[C]` `[SP]` | S6, S10 |

### M. Ledger verification and the commit fence

| ID | Requirement | Evidence | Phase |
|---|---|---|---|
| M1 | The ledger re-verifies the 3 vote signatures, the declaration, the approval, roles from the directory, R1, issuer trust, scope, `cnf`, TTL and skew independently | `[C]` (one negative case each) | S5, S6 |
| M2 | It never trusts unsigned coordinator status | `[C]` (the forged-coordinator probe from the review now fails) | S5 |
| M3 | 3 nonce-bound statements from distinct ACTIVE peers; replayed, wrong-nonce, old-membership and skewed statements are rejected | `[C]` | S5 |
| M4 | Fewer than 3 valid statements leads to `503` (fail closed) | `[C]` `[SP]` | S5 |
| M5 | A single peer answering `REVOKED` without evidence doesn't revoke | `[C]` `[SP]` | S5 |
| M6 | No LIVE caching, and no configuration option for it | `[D]` `[C]` | S5 |
| M7 | Commits happen only inside the trust fence after the re-checks of §9.5.2; `201` is sent only after a durable commit | `[C]` | S5 |
| M8 | `TestFence_InFlight`, `TestFence_PeerPath`, `TestFence_PeerPathByzantine`, `TestFence_IssuerDistrust`, `TestIdempotency_AcrossRevocation` and `TestFence_CrashBetweenFsyncAndReceipt` pass under `-race` (50 seeds where specified) | `[C]` | S5 |
| M9 | System `revocation_race`: zero commits after the effective point; every committed transaction has `txn_seq ≤ fence_txn_seq` | `[SP]` `[SC]` | S9 |
| M10 | `Idempotency-Key` is required; `GET /v2/transactions/by-key/{key}` returns the original outcome | `[C]` | S5 |
| M11 | The trust store reloads before the listener opens; receipts are honoured after a restart | `[SP]` | S5 |

### N. Issuer compromise

| ID | Requirement | Evidence | Phase |
|---|---|---|---|
| N1 | A stolen IAM key mints accepted tokens before `ISSUER_COMPROMISE` (shows the threat is real) and rejected tokens after, regardless of `iat`, before, during and after an epoch | `[SP]` `[SC]` (`reclaim fault steal-iam-key`) | S6 |
| N2 | Only a Security Analyst signature (from `reclaim sign`) is accepted | `[C]` | S6 |
| N3 | Peers push the statement to the ledger until they get a receipt; the ledger's digest pull finds it if pushes are lost | `[C]` `[SP]` | S5, S6 |
| N4 | The compromised `kid` is never re-trusted; a new key needs an EA trust-config update | `[C]` | S6 |
| N5 | The console shows `PENDING` until the receipt arrives | `[FE]` | S10 |

### O. Epoch revocation

| ID | Requirement | Evidence | Phase |
|---|---|---|---|
| O1 | Valid sources only: an operator with `recovery:revoke`, an equivocation proof, or 2 distinct peers' evidence-backed votes. A single peer is refused | `[C]` | S5 |
| O2 | Push to the ledger and peers, durable acks, receipts, 5-s anti-entropy (peers and ledger) | `[C]` `[SP]` | S5 |
| O3 | Revoker states appear only when their guarantee holds (§9.3.2 item 6) | `[C]` `[FE]` | S5, S10 |
| O4 | A revocation hidden by the coordinator still reaches the ledger through peers | `[SP]` | S9 |
| O5 | Race scenarios: 2 holders shows `PENDING`; 3 holders → rejected on 100/100 queries; 4 holders with one lying peer → 100/100 | `[SP]` | S9 |
| O6 | A revoked epoch is final | `[U]` | S5 |

### P. Membership and quarantine

| ID | Requirement | Evidence | Phase |
|---|---|---|---|
| P1 | Membership revocation and epoch revocation use different documents, domains and storage; neither triggers the other implicitly | `[U]` `[C]` | S5 |
| P2 | An equivocation proof quarantines the peer **and** revokes the epochs, as two separately audited events | `[C]` `[SP]` | S5 |
| P3 | After quarantine or revocation, epochs left with fewer than 3 countable signers are unusable | `[C]` | S5 |
| P4 | Quarantine is lifted only by an EA manifest | `[C]` | S8 |

### Q. Audit

| ID | Requirement | Evidence | Phase |
|---|---|---|---|
| Q1 | Canonical encoding; domain-separated hashes and signatures; an fsync before an event counts | `[U]` | S7 |
| Q2 | Checkpoints every 25 events or 10 s; peers verify the extension and countersign durably; anchored at 3 | `[C]` `[SP]` | S7 |
| Q3 | Truncation, rewrite and a forged chain (with any key) give **INVALID**; peers unreachable gives **UNVERIFIED** | `[C]` `[SP]` | S7 |
| Q4 | `reclaim audit verify <export> --peers …` gives the same result as the server, outside the coordinator | `[SP]` | S7 |
| Q5 | Flooding: anonymous messages are impossible; registered peers are rate-limited; rejections are summarized once per source per minute; the ceiling of 100k triggers snapshot and rotation | `[C]` (repeat of the 5,000-request flood: bounded growth) | S3, S7 |
| Q6 | Every security event in the docs appears in the chain: `GATEWAY_ASSERTION_REJECTED`, `MEMBERSHIP_CHANGED`, revocations, receipts, simulated events with `simulated: true`, … | `[C]` | S3–S8 |

### R. Persistence and restart

| ID | Requirement | Evidence | Phase |
|---|---|---|---|
| R1 | The WAL record format and the commit order (append → fsync → acknowledge) are as in §12.1 | `[U]` | S2 |
| R2 | A torn tail is truncated and logged; corruption before the tail refuses start with `STATE_CORRUPTED` | `[U]` | S2 |
| R3 | The single-writer lock prevents two copies of a peer from sharing state | `[U]` `[SP]` | S2 |
| R4 | Restart behaviour in §12.3 holds for a peer, the coordinator (in VOTING and in ACTIVE) and the ledger | `[SP]` `[SC]` | S2, S9 |
| R5 | The issuer key is never written to disk | `[D]` `[U]` (filesystem scan in a test) | S2 |

### T. Lab-only simulations

| ID | Requirement | Evidence | Phase |
|---|---|---|---|
| T1 | Lab mode is off by default; `/v2/lab/*` returns 404 when off | `[SP]` `[SC]` | S8 |
| T2 | With `--lab` and `simulation:run`, each of the 8 scenarios runs and changes inputs only; every effect has `simulated: true` in state, audit and API | `[C]` `[SP]` | S8 |
| T3 | No scenario writes a final status directly (source scan + tests) | `[D]` `[C]` | S8 |

### U. Monitoring and metrics

| ID | Requirement | Evidence | Phase |
|---|---|---|---|
| U1 | Prometheus scrapes over mTLS as identity `monitor` | `[SC]` | S9 |
| U2 | No metric or analyst field appears in any policy input or trust decision | `[P]` `[C]` | S3 |
| U3 | An unavailable analyst reports `UNAVAILABLE`; analyst output is labelled advisory | `[C]` `[FE]` | S10 |
| U4 | Health checks exist for every Compose service (`phoenix healthcheck` over mTLS) | `[SC]` | S9 |

### V. Frontend integration and data origin (all pages)

| ID | Requirement | Evidence | Phase |
|---|---|---|---|
| V1 | `mockData.ts`, `simulations.ts` and `mockHash.ts` are removed, with the reason in the commit; the 11 importing files use the API client; layout and components are kept | `[D]` | S10 |
| V2 | No hardcoded operational data in `frontend/src`; an ESLint rule forbids test imports | `[FE]` (lint) `[D]` | S10 |
| V3 | The fixture canary is absent from `dist/` and from release binaries | `[FE]` `[R]` | S10 |
| V4 | A clean install shows real empty states (no sample incidents, epochs or audit entries beyond the real initialization events) | `[FE]` `[E2E 3]` | S10 |
| V5 | Action contract: every action calls the endpoint in §22.2, and an independent API read confirms the state change | `[FE]` | S10 |
| V6 | Failure injection per endpoint (500, timeout, 403, dropped SSE): an error state is shown, nothing unlabelled, dependent actions disabled | `[FE]` | S10 |
| V7 | "As of" times on every panel; STALE after 10 s; SSE with polling fallback | `[FE]` | S10 |
| V8 | Controls follow `/auth/session` permissions; a 403 is shown as "not permitted" | `[FE]` | S10 |
| V9 | Session expiry drops in-memory data and redirects to login; nothing in `localStorage` | `[FE]` | S10 |
| V10 | Lab banner and SIMULATED badges are always present in lab mode, absent otherwise | `[FE]` | S10 |
| V11 | Responsive layout at 360, 768 and 1440 px; keyboard navigable; accessible names on controls | `[FE]` | S10, S11 |

### W. Frontend pages (each must pass every V item, plus its own items)

| ID | Page | Page-specific requirement | Evidence | Phase |
|---|---|---|---|---|
| W1 | Login | Success, wrong password, lockout message, logout, expired session | `[FE]` | S10 |
| W2 | Overview | Quorum count, epoch state, issuer trust, SAFE MODE and recent events all equal the values from an independent API read, including during a real peer kill | `[FE]` `[E2E 14]` | S10 |
| W3 | Peer Network | Exactly the manifest's peers; liveness and eligibility change within 10 s of a real kill and restart; quarantine reason shown | `[FE]` `[E2E 14]` | S10 |
| W4 | Incidents | Prepare → block shown → signature pasted → server verdict shown; self-approval refusal shown; issuer compromise flow | `[FE]` `[E2E 6–8]` | S10 |
| W5 | Recovery | Votes per peer match the coordinator's bundle; credential issuance and ledger acceptance shown; revocation states and `fence_txn_seq`; payment test shows the ledger's real response | `[FE]` `[E2E 9–12]` | S10 |
| W6 | Security | Capsule provenance and witnesses; VALID / INVALID / UNVERIFIED with reasons; audit export downloads the real chain | `[FE]` `[E2E 13, 15]` | S10 |
| W7 | Lab | "Lab mode is off" when off; scenarios run and are badged when on | `[FE]` `[E2E 16]` | S10 |

### X. Deployment: Docker Compose

| ID | Requirement | Evidence | Phase |
|---|---|---|---|
| X1 | `reclaim init` then `docker compose up` starts every service healthy, with mTLS, per-service secrets, volumes and the networks of §14 | `[SC]` | S9 |
| X2 | The full Part B scenario passes on Compose | `[SC]` | S12 |
| X3 | `docker compose down` then `up` keeps state (volumes) | `[SC]` | S9 |
| X4 | Reported **NOT EXECUTED** unless it ran on a Docker host or in CI | `[D]` | always |

### Y. Deployment: local (no Docker)

| ID | Requirement | Evidence | Phase |
|---|---|---|---|
| Y1 | `scripts/start-local.sh` and `start-local.ps1` start the same 10 processes plus the relays, with the same keys, mTLS, policies and state layout | `[SP]` (W) | S9 |
| Y2 | The full Part B scenario passes in the local profile on Linux, and on Windows | `[SP]` (W) | S12 |
| Y3 | Memory stays within an 8 GB laptop's budget (≈ 10 × 30–60 MB, measured) | `[SP]` (W) | S12 |
| Y4 | Docker and local differ only in process start-up: the same tests pass on both | `[SP]` `[SC]` | S12 |

### Z. Documentation and honesty

| ID | Requirement | Evidence | Phase |
|---|---|---|---|
| Z1 | README, SECURITY, THREAT_MODEL and DEMO describe v2 as built; every claim matches a passing test; no "decentralized", "immediate revocation", "global revocation", "attestation" or "AI detection" claim beyond the design | `[D]` | S12 |
| Z2 | Every residual risk in the threat model's register (its §5, RR1–RR17), the semantics in its §4.8 and the out-of-scope list in its §7 appear in the user docs, at the place the register names | `[D]` | S12 |
| Z3 | The final report lists exactly what ran, where and with which toolchain, and what didn't run, and why | `[D]` | S12 |

---

## Part B — End-to-end acceptance scenario (from a clean installation)

Run in **both** profiles: local (Linux, and Windows by you, blocker B3) and Compose (on Docker or CI, blocker B2). The scenario driver in `tests/system/e2e_test.go` automates every step and records evidence. The same steps are also performed once by hand through the console.

**Preconditions:**
- An empty directory with no previous state.
- Three operator machines, which may be VMs or separate user accounts:
  - **alice** (Recovery Operator)
  - **bob** (Recovery Approver)
  - **carol** (Security Analyst)

| # | Step | Action | Expected, observable result | Verified by |
|---|---|---|---|---|
| 1 | **Verify the tools** | Each operator downloads the `reclaim` release and verifies it with §6.6 | `ssh-keygen -Y verify` reports a good signature; the hash matches; the fingerprint equals the one read out | Commands' output |
| 2 | **Initialize** | `reclaim init`; each operator runs `reclaim sign init`; the EA holder enrols alice, bob and carol with their public keys; the EA key is moved offline | Random keys; manifest v1, directory v1 and trust config v1 signed; `reclaim init` refuses to run a second time | Files, signatures, B1–B2 |
| 3 | **Start** | Compose: `docker compose up`. Local: `scripts/start-local` | All services healthy; no plaintext port; the console at `https://127.0.0.1:8443` shows the login page; after login, real empty states (no incidents), 5 peers from the manifest, issuer trusted, no lab banner | Health checks, port scan, `[FE]` V4 |
| 4 | **Peer discovery** | Wait ≤ 30 s | Every peer reports the 4 others through signed gossip; Peer Network shows 5/5 live, links mutually confirmed; a non-registered libp2p node trying to connect is refused | Peer logs, API, I2 |
| 5 | **Operator authentication** | alice, bob and carol log in; an anonymous request is sent; a wrong password is tried 10 times on a test account | Sessions created; the anonymous request gets 401; the account locks; the audit chain has login events | Gateway responses, audit |
| 6 | **Real compromise and detection** | `reclaim fault steal-iam-key`; the attacker tool mints a normal token and pays | **The ledger accepts it**, showing the threat is real before any declaration | Ledger `201` |
| 7 | **Issuer compromise** | carol prepares `ISSUER_COMPROMISE`, signs it in `reclaim sign`, submits it | `PENDING` → `EFFECTIVE AT LEDGER` (receipt); the attacker's tokens are now refused regardless of `iat`; payment-api's normal path is refused too (fail-safe) | Ledger `403`, receipt, N1 |
| 8 | **Incident declaration** | alice prepares a recovery declaration (capsule, scope, expiry), verifies the fields in `reclaim sign`, types the incident ID, signs and pastes the signature | Incident `DECLARED`, signed by alice; audit event | API, audit |
| 9 | **Independent approval** | bob tries to approve with alice's session → refused. bob approves in his own session, cross-checking the short code with alice | Self-approval refused (R1); then `APPROVED` with bob's signature | API, audit, E4 |
| 10 | **Peer quorum** | Automatic after approval | Each peer verifies independently and votes; gossip shows `PROPOSAL_SEEN` and `VOTE_CAST`; `AUTHORIZED` → `ACTIVE` with exactly the distinct signers listed | Peer logs, bundle, W5 |
| 11 | **Credential issuance and ledger transaction** | alice runs the payment test (amount entered) | payment-api obtains a certificate-bound recovery token; the ledger queries 3 peers and commits; the console shows `txn_seq` from the ledger. Replaying the token from another certificate → refused | Ledger list, L2 |
| 12 | **Revocation** | Start a continuous stream of payment tests (the driver: 200 concurrent); alice revokes the epoch in `reclaim sign` | Status goes `PENDING` → `EFFECTIVE AT LEDGER` (with `fence_txn_seq`) → `EFFECTIVE, BYZANTINE-TOLERANT`. Every transaction after the effective point is refused; every committed one has `txn_seq ≤ fence_txn_seq` | Ledger list vs receipt, M9 |
| 13 | **Audit verification** | Security page → Verify; then export and run `reclaim audit verify export.json --peers …` | VALID in both; anchored checkpoint shown. Then a copy of the export with one event removed is verified → INVALID with the reason | Verifier output, Q3–Q4 |
| 14 | **Real failure handling** | (a) Kill peer-3: the console shows 4/5 within 10 s. A new incident, approved and run, authorizes with 4 peers. (b) Kill peers 4 and 5 as well → SAFE MODE, nothing authorizes. (c) Restart them; partition {4,5} → the majority authorizes, the minority can't; heal. (d) Restart the coordinator during an ACTIVE epoch → `ISSUER_LOST` | Matches §15; every UI status equals an independent API read at each point | G1–G4, W2–W3 |
| 15 | **Audit after failures** | Verify again with peers 4 and 5 down | VALID if 3 anchoring peers are reachable, otherwise **UNVERIFIED** (never VALID by default) | Q3 |
| 16 | **Lab mode (labelled)** | Restart with `--lab`; run one scenario | LAB MODE banner; effects badged SIMULATED; audit shows `simulated: true`; the reactions are real | T2, V10 |
| 17 | **Restart persistence** | Stop everything and start again | Incidents, epochs (terminal), revocations, receipts, issuer distrust and the audit chain all reload; verify → VALID | R4 |

**Scenario pass criteria.**
- Every "expected" column holds.
- The console and an independent API client agree at every step.
- No step relied on fixtures, stand-ins or hand-edited state.
- The run log, the audit export and the ledger's transaction list are attached to the report.

---

## Part C — Phase to checklist map

| Phase | Items that must pass to close it |
|---|---|
| S0 | A1–A3 |
| S1 | A4–A6, B1–B11, C1–C4, E8 |
| S2 | H1, H4–H5, K5, R1–R5 |
| S3 | D1–D11, G7, H7, J4, Q5, U2 |
| S4 | E1–E7, F1–F2, F5, H2–H3, J1, J5, K2, K4 |
| S5 | H3, H6, H8, I1–I5, J2, K3, M1–M8, M10–M11, N3, O1–O3, O6, P1–P3, G6 |
| S6 | L1–L6, M1, N1–N2, N4 |
| S7 | Q1–Q4, Q6 |
| S8 | J3, J6–J7, K1, K6, P4, T1–T3 |
| S9 | A8, C5, M9, O4–O5, G1–G5, G8, U1, U4, X1, X3, Y1, F4 |
| S10 | A7, I6, L6, N5, O3, U3, V1–V11, W1–W7 |
| S11 | V11 (visual redesign; no functional regression: V and W re-run) |
| S12 | F1–F3, X2, X4, Y2–Y4, Z1–Z3, Part B in both profiles |
