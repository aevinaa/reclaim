# RECLAIM v2 — completion report

Branch `security-architecture-hardening` (local commits only; nothing pushed). Report date 2026-12-10.
Design baseline: ARCHITECTURE_V2 rev 3 · THREAT_MODEL_V2 rev 3 · ACCEPTANCE_CHECKLIST (all approved; in `docs/design/`).

This report follows the checklist's report rule: what ran, where, with which toolchain, and what did not run and why. **Nothing that did not run is reported as passed.**

---

## 1. Where things were run, and what that evidence is worth

| | Development environment used for this work | Required for acceptance |
|---|---|---|
| OS | Linux x86-64 (container) | Linux **and Windows** (and macOS for F3) |
| Go | **1.25.1** (1.26.6 was not available) | **1.26.6** (as in `go.mod`) |
| Go modules | `proxy.golang.org` / `sum.golang.org` **refused by the network policy**. libp2p, GossipSub, multiaddr, pgx and OPA were replaced **at build time only** by compile-only API stubs (`-modfile`, outside the repository) | the **real** modules (`go mod tidy` / `go mod download`) |
| Node / npm | Node 22.23.5, npm registry available | Node 22 |
| Docker | CLI 29.9.3 and Compose v5.7.1, **no daemon** | Docker Engine ≥ 26 with a daemon |
| Browser | none for Playwright | Chromium (Playwright) |

**Consequences, stated plainly:**

1. Every Go test result below comes from Go 1.25.1 with stubbed libp2p/OPA/pgx. The tests that passed do not exercise the stubbed code paths (peers use an in-memory gossip bus in component tests; the coordinator flow test uses an allow-all policy function; the ledger tests use the file store), but under the checklist's decision 4, **results obtained with stand-in libraries do not count as acceptance evidence.** They are development evidence. The real run is one command once the modules are reachable: `go test -race ./...` (CI: `.github/workflows/ci.yml`).
2. The test that needs the real OPA engine (`TestPoliciesWithOPA`, and `opa test`) **fails against the stub** — as expected, since the stub is not OPA. It is reported **NOT EXECUTED**, not failed and not passed.
3. Nothing involving real libp2p networking, PostgreSQL, multiple OS processes, Docker containers, Windows, a browser, or a release was executed.

### Status labels used below

| Label | Meaning |
|---|---|
| **TESTED** | Implemented, and the named test or inspection was executed in the development environment above and passed. For Go tests: development evidence only (see 1.) |
| **IMPLEMENTED** | Code written and reviewed; the test or procedure that proves it is written but **NOT EXECUTED** here (reason given), or no dedicated test exists (said so) |
| **NOT EXECUTED** | Needs an environment or an action that was not available: real modules, Docker daemon, Windows, browser, release key, or a person |
| **PARTIAL** | Part of the requirement is not implemented. The missing part is stated. (Used only where honesty requires it) |

An item with several evidence tags (e.g. `[C] [SP]`) can be TESTED for one tag and NOT EXECUTED for another; the note says which.

---

## 2. Test report

### 2.1 Executed (development environment)

| Command (from `backend/` unless stated) | Result |
|---|---|
| `go vet ./...` for linux, windows, darwin; and with `-tags "failpoints lab system"` (linux, windows) | **clean** |
| `go test -race -count=1 -skip TestPoliciesWithOPA ./...` | **16 packages ok; 55 top-level tests + 7 subtests PASS; 0 FAIL; 0 SKIP** |
| `go test -race -count=1 -tags lab ./services/peer` | **ok** (`TestByzantineEquivocationDetected` PASS; `TestByzantineRefusedWithoutLabBuild` skipped by design in a lab build) |
| `go test -race -count=1 -v -tags failpoints ./services/ledger` (full, **50 seeds × 500 transactions**) | **ok**, 114 s; all 5 fence tests and 5 ledger tests PASS; 50/50 seeds |
| `go test -count=1 -v -tags failpoints ./services/ledger` (no race) | **ok**, 50/50 seeds |
| `go test -v ./tests/compose` (Docker CLI `compose config`, no daemon) | **ok**, 3 PASS |
| `docker compose --profile audit --profile tools --profile attacker --profile monitoring config -q` (repository root) | **valid** |
| `bash -n` on every shell script; `bash scripts/secret-scan.sh` | **clean** (204 tracked files) |
| `frontend/`: `npx tsc -b`, `npm run lint` (max-warnings 0), `npm run build`, `npm test`, `npm run check:fixtures`, `npx playwright test --list` | **all clean**; Vitest **6/6 PASS**; Playwright **14 tests listed** (not run) |
| ESLint rule probe: a file in `src/` importing `../tests/...` | **rejected** by lint (then removed) |

**Executed Go tests, by package** (all PASS with `-race`):

| Package | Tests |
|---|---|
| cmd/reclaim | TestParseInterspersed · TestInit_RandomKeysNoOverwritePermissions · TestEA_VersionedDocuments · TestRepositoryInvariants · TestInit_NoV1DemoKeys · TestE1_EncryptedOperatorKey · TestE2_NoNetworkInSigner · TestE3_RecomputesHash · TestE4_Refusals · TestE5_ShowsEveryField · TestE6_OutputFields · TestServiceStartRefusals (7 subtests) |
| internal/audit | TestAuditStates · TestSegment |
| internal/canon | TestCanonicalOrderingAndIntegers |
| internal/gossip | TestEnvelopeChecks · TestReplayAndReorder |
| internal/lifecycle | TestEveryEdge · TestNoDirectStatusAssignment |
| internal/pki | TestMutualTLSIdentity |
| internal/policy | TestCorruptedBundleRefused |
| internal/sig | TestDomainSeparationAllPairs · TestTamperedBodyRejected |
| internal/token | TestTokenChecks |
| internal/verify | TestTwoPersonRule · TestQuorumCounting · TestRevocationSources · TestStatementFreshness |
| internal/wal | TestAppendReplaySnapshot · TestTornTailTruncated · TestCorruptionBeforeTailRefuses · TestSingleWriterLock |
| services/coordinator | TestEndToEndInProcess · TestAssertionRolesIgnored · TestEADocumentChangesAudited · TestPeerStateSuspectNotOffline · TestRouteMatrix |
| services/gateway | TestLoginSessionCSRFAndAssertion · TestLockout · TestSecurityHeaders |
| services/ledger | TestRecoveryTransactionAndCnf · TestBareRevokedFromOnePeerDoesNotRevoke · TestIdempotencyAcrossRevocation · TestReceiptSurvivesRestart · TestIssuerDistrustRegardlessOfIat · TestRouteMatrix; with `failpoints`: TestFence_InFlight · TestFence_PeerPath · TestFence_PeerPathByzantine · TestFence_IssuerDistrust · TestFence_CrashBetweenFsyncAndReceipt |
| services/peer | TestQuorumVotingAndRule2 · TestByzantineRefusedWithoutLabBuild · TestRevocationPropagatesAndStatus · TestRestartKeepsVoteAndRefusesConflict · TestLabOfflineRefuses · TestRouteMatrix; with `lab`: TestByzantineEquivocationDetected |
| tests/compose | TestNetworksAndPorts · TestSecretsIsolation · TestHealthchecksAndReadOnly |

**Failed:** none of the executed tests.
**Skipped:** none in the normal run. In the `lab` run, `TestByzantineRefusedWithoutLabBuild` skips itself (it is about non-lab builds).

### 2.2 Written but NOT EXECUTED

| Test | Why not executed | How to run |
|---|---|---|
| `internal/policy` **TestPoliciesWithOPA** (Go mirror of the Rego tests) | needs the real OPA module; it fails against the compile-only stub, which is not evidence either way | `go test ./internal/policy` |
| **`opa test -v backend/policy`** (`policy_test.rego`) | `opa` binary not available | CI job `opa` |
| **tests/system `TestAcceptanceScenario`, local profile** (Part B steps 2–17, plus B4 log scan) | real libp2p modules, multi-process | `go test -tags system -timeout 40m -v ./tests/system` |
| **tests/system, Compose profile** (`RECLAIM_E2E_PROFILE=compose`) | no Docker daemon | see README |
| **Playwright** `frontend/tests/e2e/console.spec.ts` (14 tests: W1, W2, W3, V4, V6 ×2, V7, V8, V9, V10, V11, W5, W6, W7) | needs the running system and a browser | `frontend/tests/e2e/README.md` |
| Release pipeline (`scripts/release-build.sh`, `release.yml`) | Go 1.26.6 + modules; no release key | `docs/RELEASE.md` |
| Everything on **Windows** (W) | no Windows host | README → Windows |

---

## 3. Checklist mapping (Part A)

Test names refer to §2. "Driver step n" = step n of `backend/tests/system/e2e_test.go` (NOT EXECUTED).

### A. Repository, build and toolchain

| ID | Status | Evidence / note |
|---|---|---|
| A1 | TESTED | [D] `git branch -v`: work on `security-architecture-hardening`, branched from `live`; `live` and `frontend` untouched; nothing pushed or force-pushed |
| A2 | TESTED | [D] commit `5a0d157`; every removal/move is explained in its commit message (`1e05d7d`, `c823e95`) |
| A3 | TESTED | [D] `scripts/secret-scan.sh` clean (204 files). [R] the CI step (`secret-scan.yml`) is written, NOT EXECUTED in CI |
| A4 | PARTIAL | Go 1.26.6 in `go.mod`, Dockerfile builder, CI and `release-build.sh` (which refuses any other version). **Base images are pinned by tag, not by digest** (procedure in RELEASE.md) |
| A5 | NOT EXECUTED | module proxy refused here. `go mod tidy` must record the OPA `go.sum` entries (README); CI prints `go list -m all` |
| A6 | TESTED | dev run, all packages pass with `-race` except the real-OPA test (NOT EXECUTED). Acceptance requires the re-run with real modules |
| A7 | TESTED | `tsc -b` and `npm run build` clean (with the installed `node_modules`; `npm ci` runs in CI) |
| A8 | TESTED | [D] `backend/dashboard/LEGACY.md`; nothing in Compose, Dockerfile, scripts or CI references it |

### B. Initialization and key management

| ID | Status | Evidence / note |
|---|---|---|
| B1 | TESTED | TestInit_RandomKeysNoOverwritePermissions (two inits: every private file differs; no two keys equal). [SP] driver step 2 NOT EXECUTED |
| B2 | TESTED | same test (second init refused; EA key unchanged). Driver step 2 also checks it |
| B3 | TESTED (Linux) | same test (`0600` + `CheckPrivatePermissions`). Windows ACL path (`icacls`) **NOT EXECUTED** |
| B4 | IMPLEMENTED | keys are never printed (init prints fingerprints only). Driver `scanLogsForKeys` scans all service logs for every key line — NOT EXECUTED |
| B5 | TESTED | TestRepositoryInvariants (no `DeterministicKey`, `PHOENIX_TLS_MODE`, `PHOENIX_DEMO` in any non-test Go file) |
| B6 | TESTED | TestInit_NoV1DemoKeys (no trusted key equals a v1 label-derived key) + TestQuorumCounting/TestTokenChecks (keys outside the manifest/trust config rejected). [SP][SC] NOT EXECUTED |
| B7 | TESTED | TestSecretsIsolation (Compose: each service mounts only `secrets/<own id>`); [D] `local.go` passes only `secrets/<id>`. [SC][SP] NOT EXECUTED |
| B8 | TESTED | TestServiceStartRefusals: missing key, bad permissions, identity/certificate mismatch, tampered EA signature, manifest rollback, peer key ≠ manifest. [SP] NOT EXECUTED |
| B9 | TESTED | TestEA_VersionedDocuments (enrol, revoke-peer → new signed versions; tamper detected); TestEADocumentChangesAudited (each loaded version audited with its hash) |
| B10 | IMPLEMENTED | `reclaim ea rotate-peer / revoke-peer / enroll-peer`; votes are checked against the current manifest key (TestQuorumCounting covers non-manifest keys). [SP] NOT EXECUTED |
| B11 | TESTED | TestSecretsIsolation (no `secrets/ea` or `secrets/ca` mount; tools container has no network); TestRepositoryInvariants (launcher never references the EA key) |

### C. Transport and service identity

| ID | Status | Evidence / note |
|---|---|---|
| C1 | TESTED ([C]) | TestMutualTLSIdentity (TLS 1.3, client certificate required, foreign CA refused). Port scan [SP][SC] NOT EXECUTED |
| C2 | TESTED | TestRepositoryInvariants; the only `InsecureSkipVerify` is the one replaced by `VerifyConnection` chain verification (checked by the same test) |
| C3 | TESTED (peer, ledger, coordinator) | TestRouteMatrix ×3: the registered route table equals §16 exactly, and every route × 14 identities (+ anonymous) gives 401/403/pass as declared; unknown routes 403. payment-api and normal-iam routers (3 and 3 routes) are not in a matrix test |
| C4 | TESTED ([C]) | TestMutualTLSIdentity (anonymous handshake fails); TestRouteMatrix (no certificate → 401). [SP][SC] NOT EXECUTED |
| C5 | TESTED | TestNetworksAndPorts (peers only on `mesh`; only the gateway publishes, on 127.0.0.1; tools has no network). [SC] running stack NOT EXECUTED |

### D. Gateway, sessions and human RBAC

| ID | Status | Evidence / note |
|---|---|---|
| D1 | IMPLEMENTED | gateway serves `https.crt` from the console CA on :8443. [SP][SC] driver step 3 NOT EXECUTED |
| D2 | TESTED ([C]) | TestLoginSessionCSRFAndAssertion (PBKDF2 directory login), TestLockout. [FE] W1 NOT EXECUTED |
| D3 | PARTIAL-TESTED | cookie flags, new ID per login, logout tested. Idle (15 min) / absolute (8 h) timeouts implemented but **not tested** (no clock-injection test written) |
| D4 | TESTED | missing CSRF and cross-origin requests refused (TestLoginSessionCSRFAndAssertion) |
| D5 | TESTED ([C]) | TestSecurityHeaders (CSP without inline script, `frame-ancestors 'none'`; no inline script in the built console). [FE] NOT EXECUTED |
| D6 | TESTED | TestLoginSessionCSRFAndAssertion (assertion signed, request-bound, no roles); TestAssertionRolesIgnored (coordinator: identity, signature, nonce replay, own directory) |
| D7 | TESTED ([C]) | TestAssertionRolesIgnored (injected roles ignored and logged as `GATEWAY_ASSERTION_REJECTED`/anomaly). [SP] NOT EXECUTED |
| D8 | NOT EXECUTED | `policy_test.rego` and TestPoliciesWithOPA cover the matrix and R1–R6; need real OPA. Go-side RBAC table (`ea.RolePermissions`) is used by every service |
| D9 | PARTIAL-TESTED | Auditor/analyst cannot approve and admin cannot initiate: TestTwoPersonRule ([C]) and Rego tests (NOT EXECUTED). R2 (one person Operator+Approver) is enforced by `Directory.Validate` — **no negative test** |
| D10 | TESTED | gateway unknown route → 403 (TestLoginSessionCSRFAndAssertion); service routers (TestRouteMatrix). [P] NOT EXECUTED |
| D11 | IMPLEMENTED | [D] no handler returns key material; the gateway holds only its own TLS/assertion keys. No automated response scan |

### E. Operator signing (`reclaim sign`)

| ID | Status | Evidence / note |
|---|---|---|
| E1 | TESTED | TestE1_EncryptedOperatorKey (PBKDF2-SHA256 600k, AES-256-GCM, no seed in file, wrong passphrase refused, fresh salt/nonce, operator ID bound) |
| E2 | TESTED | TestE2_NoNetworkInSigner (signer files and their internal imports contain no `net`, `net/http`, libp2p) |
| E3 | TESTED | TestE3_RecomputesHash (forged hash and non-canonical payload refused) |
| E4 | TESTED | TestE4_Refusals: unknown domain, missing fields, expired, lifetime > 10 min, scope outside capsule, TTL above trust config, self-approval, wrong signer, wrong confirmation, non-interactive input. **A real bug was fixed**: `/dev/null` used to pass the terminal check |
| E5 | TESTED | TestE5_ShowsEveryField (every §6.5 field, local time and UTC) |
| E6 | TESTED | TestE6_OutputFields (exactly the five fields; signature verifies) |
| E7 | TESTED | TestE6_OutputFields (signature invalid in another domain); TestTwoPersonRule (approval reused as rejection refused) |
| E8 | TESTED | TestDomainSeparationAllPairs (every pair of the 20 domains) |

### F. Release integrity

| ID | Status | Evidence / note |
|---|---|---|
| F1 | NOT EXECUTED | `release-build.sh` + `release.yml` (double build, `diff SHA256SUMS`). Needs Go 1.26.6 + modules |
| F2 | NOT EXECUTED | `release-sign.sh` / `ssh-keygen -Y verify`; **no release key exists yet** (maintainer creates it) |
| F3 | NOT EXECUTED | `release-verify.sh` (Linux/macOS), `release-verify.ps1` (Windows) |
| F4 | IMPLEMENTED | failpoints behind `failpoints` tag; **Byzantine behaviour moved behind the `lab` tag** (TestByzantineRefusedWithoutLabBuild TESTED); `release-build.sh` greps every binary for the lab, failpoint and fixture markers — NOT EXECUTED |
| F5 | NOT EXECUTED | `reclaim ea set-release-key` exists; README/RELEASE_KEY.pub wait for the real key |

### G. Real failure handling

| ID | Status | Evidence / note |
|---|---|---|
| G1 | IMPLEMENTED | `reclaim fault kill/start`; peer restart reloads votes (TestRestartKeepsVoteAndRefusesConflict TESTED). Driver step 14a NOT EXECUTED |
| G2 | IMPLEMENTED | driver steps 14a (4 peers authorize) and 14b (2 reachable → SAFE MODE, nothing authorizes) NOT EXECUTED |
| G3 | IMPLEMENTED | relay partition (local) / network disconnect (Compose); driver step 14b NOT EXECUTED |
| G4 | IMPLEMENTED | coordinator reload, ACTIVE → `ISSUER_LOST` on restart. [SP][SC] NOT EXECUTED (no restart test) |
| G5 | TESTED ([C], lab build) | TestByzantineEquivocationDetected (proof, both authorizations revoked, peer quarantined by every honest peer). [SP][SC] NOT EXECUTED |
| G6 | TESTED | TestStatementFreshness (skewed statement invalid); TestRecoveryTransactionAndCnf (fewer than 3 valid → 503) |
| G7 | PARTIAL-TESTED | TestCorruptedBundleRefused (start refused on hash mismatch). Deny-on-OPA-error path needs real OPA — NOT EXECUTED |
| G8 | TESTED | TestSecretsIsolation (no Docker socket anywhere); [D] gateway has no process or Docker control |

### H. Peers

| ID | Status | Evidence / note |
|---|---|---|
| H1 | TESTED ([D]) | init creates per-peer identity, TLS key and state; Compose per-peer containers and volumes (TestSecretsIsolation). [SP][SC] NOT EXECUTED |
| H2 | IMPLEMENTED | peer witnesses only EA-provenanced, valid capsules whose hash it computes. No dedicated negative test |
| H3 | PARTIAL-TESTED | TestQuorumVotingAndRule2 (unapproved / self-approved proposal refused; conflicting authorization refused) + verify-level negatives. Not one test per H3 check at peer level |
| H4 | TESTED | TestQuorumVotingAndRule2, TestRestartKeepsVoteAndRefusesConflict |
| H5 | TESTED | TestRestartKeepsVoteAndRefusesConflict (same vote re-sent after restart) |
| H6 | IMPLEMENTED | newer-manifest refusal in the vote path; no dedicated test |
| H7 | TESTED | TestRouteMatrix (peer route table has no `/admin/*`; exact set); lab route returns 404 when lab mode is off ([D]) |
| H8 | TESTED | TestRouteMatrix (`/v2/status` only `ledger-service`); TestRevocationPropagatesAndStatus (signed, nonce-bound, ERs included) |

### I. Real peer-to-peer communication

| ID | Status | Evidence / note |
|---|---|---|
| I1 | NOT EXECUTED | `internal/mesh` (Noise, GossipSub, real modules) — never compiled against the real libp2p here |
| I2 | NOT EXECUTED | membership connection gater in `internal/mesh` |
| I3 | TESTED | TestEnvelopeChecks (spoofed sender, unknown sender, skew, size), TestReplayAndReorder (replayed nonce/seq, old seq, persisted marks; reordering accepted — **a real bug fixed**) |
| I4 | TESTED | TestQuorumVotingAndRule2 (conflict refused), TestByzantineEquivocationDetected (proof verified by every peer). [SP] NOT EXECUTED |
| I5 | PARTIAL-TESTED | settle time and rules 1–2 exercised with sequential proposals; no parallel-proposal stress test |
| I6 | IMPLEMENTED | `mutual_links` only when both ends report signed gossip; driver step 4 checks 4 mutual links per peer — NOT EXECUTED |

### J. Coordinator

| ID | Status | Evidence / note |
|---|---|---|
| J1 | TESTED | TestEndToEndInProcess (self-approval refused; another operator's signature in a foreign session refused), TestTwoPersonRule |
| J2 | TESTED | TestQuorumCounting (2 don't count, 3 do, duplicates/quarantined/replayed don't) |
| J3 | TESTED | TestNoDirectStatusAssignment (source scan), TestEveryEdge |
| J4 | IMPLEMENTED | [D] policy and network calls are made outside the state lock. No automated check |
| J5 | IMPLEMENTED | no automatic declaration path exists; automatic vote collection after approval (TestEndToEndInProcess) |
| J6 | TESTED | TestPeerStateSuspectNotOffline (**was missing; implemented now**; console shows the state) |
| J7 | IMPLEMENTED | lab `reset` clears simulated inputs only. No dedicated test |

### K. Recovery lifecycle

| ID | Status | Evidence / note |
|---|---|---|
| K1 | TESTED | TestEveryEdge (all 23 legal edges, every illegal one refused) |
| K2 | TESTED | TestTwoPersonRule (expired approval cannot vote); 15-min declaration expiry in `tick` (no dedicated time test) |
| K3 | TESTED | TestQuorumCounting |
| K4 | IMPLEMENTED | authorization hash = canonical hash of every bound field; no field-by-field mutation test |
| K5 | IMPLEMENTED | `ISSUER_LOST` on restart (issuer key memory-only). [SP][SC] NOT EXECUTED |
| K6 | TESTED | TestEveryEdge (terminal states have no outgoing edge) |

### L. Credentials and workloads

| ID | Status | Evidence / note |
|---|---|---|
| L1 | PARTIAL-TESTED | TestEndToEndInProcess (tampered evidence refused, correct evidence issued). Not one test per §9.4 condition |
| L2 | TESTED | TestRecoveryTransactionAndCnf (token with another certificate refused). [SP] NOT EXECUTED |
| L3 | TESTED | TestEndToEndInProcess (TTL ≤ 120 s), TestTokenChecks (±30 s skew) |
| L4 | IMPLEMENTED | role ∩ capsule ∩ epoch enforced in Go before `workload.rego`; [P] NOT EXECUTED; no Go negative test for an over-claiming token |
| L5 | NOT EXECUTED | `workload.rego` tests (real OPA) |
| L6 | IMPLEMENTED | payment-api `/v2/pay` (assertion + `payment:test` from its own directory copy, one real ledger transaction). Driver step 11 NOT EXECUTED; no component test |

### M. Ledger verification and the commit fence

| ID | Status | Evidence / note |
|---|---|---|
| M1 | PARTIAL-TESTED | cnf, statements, issuer distrust tested in ledger tests; vote/declaration/approval/R1 negatives tested in `verify`, which the ledger calls. Not one ledger-level negative per check |
| M2 | IMPLEMENTED | the ledger verifies the bundle itself (`verify.Bundle`) and never reads coordinator status. No forged-coordinator probe test |
| M3 | TESTED | TestStatementFreshness (replay, wrong nonce, old membership, skew) |
| M4 | TESTED | TestRecoveryTransactionAndCnf (fewer than 3 → 503). [SP] NOT EXECUTED |
| M5 | TESTED | TestBareRevokedFromOnePeerDoesNotRevoke |
| M6 | TESTED | [D] no cache or option; TestFence_PeerPath (statements re-read after Δ_read) |
| M7 | TESTED | TestFence_InFlight, TestFence_CrashBetweenFsyncAndReceipt |
| M8 | TESTED (dev) | all six named tests pass under `-race`, 50 seeds (TestIdempotency_AcrossRevocation is named `TestIdempotencyAcrossRevocation`) |
| M9 | NOT EXECUTED | driver step 12 (200 concurrent payments, every recovery `txn_seq ≤ fence_txn_seq`) |
| M10 | TESTED | TestIdempotencyAcrossRevocation (key required, original outcome, 409 on different body) |
| M11 | TESTED ([C]) | TestReceiptSurvivesRestart. [SP] NOT EXECUTED |

### N. Issuer compromise

| ID | Status | Evidence / note |
|---|---|---|
| N1 | NOT EXECUTED | driver steps 6–7 (`reclaim fault steal-iam-key`: ACCEPTED before, REJECTED after regardless of iat). Component: TestIssuerDistrustRegardlessOfIat TESTED |
| N2 | TESTED | TestIssuerDistrustRegardlessOfIat (non-analyst statement refused) |
| N3 | PARTIAL-TESTED | peer push-until-receipt loop (TestRevocationPropagatesAndStatus covers epoch revocations); ledger digest pull implemented. No test with all pushes lost for issuer statements |
| N4 | IMPLEMENTED | distrusted kid is never re-trusted; new key needs `reclaim ea trust-iam-key`. No dedicated test |
| N5 | NOT EXECUTED | console shows `DISTRUST PENDING` until the receipt (Playwright/driver) |

### O. Epoch revocation

| ID | Status | Evidence / note |
|---|---|---|
| O1 | TESTED | TestRevocationSources (operator, equivocation proof, 2 distinct peers; single peer and Auditor refused) |
| O2 | PARTIAL-TESTED | push, durable acks, receipts (TestRevocationPropagatesAndStatus, TestReceiptSurvivesRestart); 5-s anti-entropy implemented (interval corrected in this phase), no dedicated loss test |
| O3 | TESTED ([C]) | TestEndToEndInProcess (status only after receipt). [FE] NOT EXECUTED |
| O4 | NOT EXECUTED | system test with the coordinator hiding a revocation (not in the driver) |
| O5 | NOT EXECUTED | system race scenarios (component equivalents TestFence_PeerPath/Byzantine TESTED) |
| O6 | TESTED | TestEveryEdge (REVOKED terminal) |

### P. Membership and quarantine

| ID | Status | Evidence / note |
|---|---|---|
| P1 | TESTED | TestDomainSeparationAllPairs; separate documents/storage ([D]) |
| P2 | PARTIAL-TESTED | TestByzantineEquivocationDetected (quarantine **and** both revocations at every peer). The "two separately audited events" at the coordinator is not asserted by a test |
| P3 | TESTED | TestQuorumCounting (quarantined signer not counted) |
| P4 | IMPLEMENTED | quarantine is lifted only by a new EA manifest. No dedicated test |

### Q. Audit

| ID | Status | Evidence / note |
|---|---|---|
| Q1 | TESTED | TestAuditStates, TestCanonicalOrderingAndIntegers, TestDomainSeparationAllPairs |
| Q2 | TESTED ([C]) | TestEndToEndInProcess (checkpoint countersigned by peers, anchored, VALID). [SP] NOT EXECUTED |
| Q3 | TESTED ([C]) | TestAuditStates (truncation, rewrite, wrong key → INVALID; no anchor → UNVERIFIED). Driver step 13 tamper check NOT EXECUTED |
| Q4 | NOT EXECUTED | driver step 13 (`reclaim audit verify` on the real export, then one event removed → INVALID, exit 3) |
| Q5 | PARTIAL | no anonymous messages (mTLS), per-identity rate limit, rejection summaries once a minute — implemented. **The 100 000-event ceiling triggers no snapshot/rotation (not implemented).** No 5 000-request flood test |
| Q6 | PARTIAL-TESTED | GATEWAY_ASSERTION_REJECTED (TestAssertionRolesIgnored), EA changes incl. MEMBERSHIP_CHANGED (TestEADocumentChangesAudited, **added in this phase**), revocations/receipts (TestEndToEndInProcess); simulated events carry `simulated: true` ([D]). No single test enumerating every documented event type |

### R. Persistence and restart

| ID | Status | Evidence / note |
|---|---|---|
| R1 | TESTED | TestAppendReplaySnapshot |
| R2 | TESTED | TestTornTailTruncated, TestCorruptionBeforeTailRefuses |
| R3 | TESTED ([U]) | TestSingleWriterLock. [SP] NOT EXECUTED |
| R4 | PARTIAL-TESTED | peer and ledger restart (TestRestartKeepsVoteAndRefusesConflict, TestReceiptSurvivesRestart). Coordinator restart in VOTING/ACTIVE: driver step 17 NOT EXECUTED |
| R5 | IMPLEMENTED | [D] the issuer key lives only in memory (`issuers` map). No filesystem-scan test |

### T. Lab-only simulations

| ID | Status | Evidence / note |
|---|---|---|
| T1 | IMPLEMENTED | lab routes 404 when off ([D] peer and coordinator handlers). [SP][SC] NOT EXECUTED |
| T2 | IMPLEMENTED | 8 scenarios + reset, `simulated: true` everywhere. Driver step 16 NOT EXECUTED |
| T3 | TESTED ([D]) | TestNoDirectStatusAssignment (no status writes outside `transitionLocked`, including lab code) |

### U. Monitoring and metrics

| ID | Status | Evidence / note |
|---|---|---|
| U1 | NOT EXECUTED | Prometheus over mTLS as `monitor` (Compose `monitoring` profile) |
| U2 | NOT EXECUTED | [P] policy inputs contain no metric/analyst field (Rego tests); [D] holds by construction |
| U3 | IMPLEMENTED | analyst `UNAVAILABLE`, labelled advisory in the console. No test |
| U4 | TESTED | TestHealthchecksAndReadOnly (every service has a `reclaim healthcheck` check; the gateway's was **added in this phase**). [SC] NOT EXECUTED |

### V. Frontend integration and data origin

| ID | Status | Evidence / note |
|---|---|---|
| V1 | TESTED | [D] mock files removed (commit `c0ead40`), pages use the API client |
| V2 | TESTED | `npm run lint` (ESLint `no-restricted-imports` for tests/fixtures/mocks, probe confirmed) + `check:fixtures` |
| V3 | TESTED (dist) | `check:fixtures` (canary absent from `dist/`). Release binaries: NOT EXECUTED (release-build check) |
| V4 | NOT EXECUTED | Playwright V4 (needs a fresh deployment) and driver step 3 (empty incidents) |
| V5 | NOT EXECUTED | Playwright W2 (UI = independent API read); signed-action contract covered by the Go driver |
| V6 | NOT EXECUTED | Playwright V6 (500 / 403 / timeout on four endpoints) |
| V7 | NOT EXECUTED | Playwright V7 ("as of" on five pages; STALE when updates stop) |
| V8 | NOT EXECUTED | Playwright V8 |
| V9 | NOT EXECUTED | Playwright V9 (storage empty; expired session → sign-in); ESLint forbids storage APIs (TESTED) |
| V10 | NOT EXECUTED | Playwright V10 |
| V11 | NOT EXECUTED | Playwright V11 (360/768/1440 px, keyboard, accessible names) |

### W. Frontend pages

| ID | Status | Evidence / note |
|---|---|---|
| W1–W7 | NOT EXECUTED | Playwright tests for W1, W2, W3, W5, W6, W7 written; W4 (signing flow) is exercised through the same API by the Go driver steps 7–9 (NOT EXECUTED). Pages implemented in `frontend/src/pages` |

### X. Deployment: Docker Compose

| ID | Status | Evidence / note |
|---|---|---|
| X1 | NOT EXECUTED | no Docker daemon. Model checks TESTED (TestNetworksAndPorts, TestSecretsIsolation, TestHealthchecksAndReadOnly); `compose config` valid |
| X2 | NOT EXECUTED | driver with `RECLAIM_E2E_PROFILE=compose` |
| X3 | NOT EXECUTED | driver step 17 (down/up keeps volumes) |
| X4 | TESTED ([D]) | this report marks every Compose item NOT EXECUTED |

### Y. Deployment: local (no Docker)

| ID | Status | Evidence / note |
|---|---|---|
| Y1 | NOT EXECUTED | `start-local.sh` (`bash -n` checked) and `start-local.ps1` start 10 processes + relay |
| Y2 | NOT EXECUTED | driver, local profile, Linux and Windows |
| Y3 | NOT EXECUTED | memory to be measured (commands in docs/WINDOWS.md) |
| Y4 | NOT EXECUTED | same driver for both profiles (implemented) |

### Z. Documentation and honesty

| ID | Status | Evidence / note |
|---|---|---|
| Z1 | TESTED ([D]) | README, SECURITY.md, DEMO.md rewritten for v2; threat model is `docs/design/THREAT_MODEL_V2.md`; v1 documents moved to `docs/legacy-v1/` with a notice. grep: "decentralized", "immediate/global revocation", "attestation" occur only as negations. ("every claim matches a passing test" cannot be fully met while the system tests are unexecuted — see §4) |
| Z2 | TESTED ([D]) | SECURITY.md lists RR1–RR17, §4.8 semantics and §7; pages: Incidents (RR1, RR2), Recovery (RR3, RR4, RR6 + receipt), Security (RR8, RR10), Lab/banner (RR13), Overview (RR14); OPERATOR_GUIDE (RR9, RR11, RR17); WINDOWS.md (RR16); DEMO.md (RR13); README (RR11) |
| Z3 | TESTED ([D]) | this report |

### Phases (Part C)

S0 (A1–A3) done. S1–S12 are implemented; **none can be formally closed** until the items above marked NOT EXECUTED run with the real modules, Docker, Windows and a browser, as the checklist requires.

---

## 4. Part B — end-to-end acceptance scenario

**NOT EXECUTED in either profile.** It is automated in `backend/tests/system/e2e_test.go`:

| Step | Automated as | Notes |
|---|---|---|
| 1 Verify the tools | — | needs a signed release (F1–F3) |
| 2 Initialize | init (twice: refusal), 5 operators enrolled (alice, bob, carol, dave, erin), capsule | operator key pairs are generated by the driver (the interactive signer refuses non-terminals); only public keys reach the EA, as in the manual procedure |
| 3 Start | `reclaim local up --lab` / `docker compose up -d --wait`; empty incident list | |
| 4 Peer discovery | 5 eligible, 4 mutual links each | the "non-registered libp2p node refused" sub-check is not automated |
| 5 Authentication | anonymous 401, Auditor 403, 10 failures → lockout, correct password refused while locked | |
| 6–7 Compromise | stolen key ACCEPTED, analyst's ISSUER_COMPROMISE, then REJECTED | |
| 8–10 | declare, initiator's approval refused, approve, ACTIVE with ≥ 3 signers | |
| 11 | payment test with the recovery credential | |
| 12 | 200 concurrent payment workers (`RECLAIM_E2E_WORKERS`), revoke, every recovery `txn_seq ≤ fence_txn_seq`, then EFFECTIVE via peers, credential refused | |
| 13 | server verify VALID; stand-alone verifier VALID; one event removed → INVALID (exit 3) | |
| 14 | kill peer-3 → 4 eligible → new recovery ACTIVE without peer-3 → revoke; partition 4,5 → SAFE MODE, approved recovery never ACTIVE; heal, restart → 5 | |
| 15 | audit status during partition never INVALID (UNVERIFIED or VALID) | |
| 16 | lab scenario labelled simulated, then reset | |
| 17 | stop and start: incidents, REVOKED epoch, receipt, issuer distrust, audit VALID | |
| evidence | audit exports, tampered export, ledger transaction list (local), service logs; B4 key scan | written to `$RECLAIM_E2E_EVIDENCE` |

---

## 5. Known limitations

Everything below is true of the code on this branch. None is hidden elsewhere.

**Build and environment**
1. **`backend/go.sum` lacks the OPA entries.** The first build must run `go mod tidy` with network access (the start scripts and Dockerfile do it automatically). Commit the result.
2. **The code was never compiled against the real libp2p v0.49.0, pubsub v0.17.0, multiaddr v0.16.1, pgx v5.9.2 or OPA v1.4.2**, only against API stubs written from their documented APIs. Small API mismatches (a renamed option, a changed signature) are possible in `internal/mesh`, `internal/policy` and the PostgreSQL store; they would show up as compile errors at the first real build.
3. The code was built with **Go 1.25.1**, not 1.26.6. No 1.26-only feature is used, but the real toolchain has not been run.
4. **Base images are pinned by tag, not digest** (A4). Procedure in RELEASE.md.
5. **No release key exists**; F1–F5 cannot be executed until the maintainer creates it.

**Not executed** (written): the system scenario (both profiles), Compose, Windows, Playwright, Rego/OPA tests, release pipeline, memory measurement (Y3).

**Functional gaps**
6. **Audit log rotation at the 100 000-event ceiling is not implemented** (Q5). The chain keeps growing in memory and in the WAL; a long-running deployment will eventually need it.
7. **payment-api's assertion nonce cache is in memory**: after a payment-api restart, an assertion captured within its 30-second validity could be replayed once against `/v2/pay` (it still needs a valid gateway signature bound to the same request body, and only the gateway identity may call the route).
8. **Gossip replay marks** are per-sender high-water marks with a 60-s reorder window; a peer restart does not persist the nonce set (the 30-s freshness check bounds the exposure).
9. **Canonical JSON does not apply Unicode NFC normalisation** (documented deviation). Two different byte sequences of the same visible string hash differently; operators see the decoded text in `reclaim sign`.
10. **The relay's control endpoint** (local profile partitions) is plaintext HTTP on loopback protected by a random token in `deploy/run/relay.token`; any process of the same user can read the token (consistent with RR16).
11. **Login lockout is per account and per client address.** On the local profile every browser is `127.0.0.1`, so ten wrong passwords from anyone lock everyone out for 15 minutes (RR17).
12. **Docker: the EA key and CA keys live in the `reclaim-deploy` volume until you move them** (README gives the commands). Only the network-less tools container mounts the whole volume.
13. **Capsule binding to the binary:** rebuilding `phoenix` changes payment-api's evidence; a new capsule is needed after every rebuild (intended, but easy to trip over).
14. The **console merges Audit into the Security page** (seven pages: Login, Overview, Peer Network, Incidents, Recovery, Security, Lab).
15. The **analyst (Ollama) is optional**; without it the Overview shows `UNAVAILABLE`/`DISABLED`.
16. **Declaration lifetime is 15 minutes** while `reclaim sign` limits approval/revocation/issuer requests to 10 minutes (per-domain interpretation of §6.5: the 15-minute approval window of §7.1 applies to declarations).
17. The S11 visual redesign keeps the approved charcoal/crimson direction from the earlier passes rather than introducing a new one.
18. Route-by-identity matrices cover the coordinator, peers and ledger; payment-api and normal-iam (3 routes each) are checked by inspection only.
19. Several checklist items have code but no dedicated test (listed as IMPLEMENTED above: D3 timeouts, D11, H2, H6, J4, J5, J7, K4, L4 Go negative, M2, N4, P4, R5, T1, U3).

**Bugs found and fixed while writing the tests in this phase** (so they are not hidden): CLI flags after positional arguments were silently ignored (`reclaim fault kill peer-3 --dir x` acted on `./deploy`); `/dev/null` passed the signer's interactive-terminal check; gossip replay protection rejected legitimately reordered messages; the peer anti-entropy digest ran every 2 s instead of 5 s; `POST /v2/credentials` also accepted `reporting-api` (spec: payment-api only); the gateway had no health check; EA document changes were not audited; SUSPECT peers were reported as OFFLINE; the Byzantine lab behaviour was present in release builds.

---

## 6. What to run first on your machine

```bash
cd backend
go mod tidy                      # records go.sum entries; fix any API mismatch it reveals (limitation 2)
go vet ./... && go test -race ./...
go test ./internal/policy        # real OPA
go test -race -tags failpoints -run 'TestFence|TestIdempotency' ./services/ledger
(cd ../frontend && npm ci && npm run build)
go test -tags system -timeout 40m -v ./tests/system          # Part B, local profile
```

Then the Compose profile, Windows, and Playwright as in the README. Please send back the output of any failure, together with `go version` and the OS, and update this report's statuses with the platform and date of each run.
