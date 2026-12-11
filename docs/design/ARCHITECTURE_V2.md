# RECLAIM v2 — Architecture (final)

**Status:** **revision 3, the final design.** No source code has been changed. Implementation (S0 onward) starts after you approve this document, `THREAT_MODEL_V2.md` and `ACCEPTANCE_CHECKLIST.md`.

**What changed in revision 3** (your final requirements):

| # | Change | Sections |
|---|---|---|
| R3-1 | Transaction vs revocation race resolved. Precise definitions of "authorized", "committed" and "effective". A ledger **trust fence** serializes commits against trust-state writes, so no transaction commits after a revocation becomes effective. Idempotency keys handle unknown outcomes. Adversarial tests added | §9.5, §9.3, §12, §16.4, §17 |
| R3-2 | Authenticity of the `reclaim sign` binary: reproducible builds, `SHA256SUMS` signed with a separate offline release key, verified with standard tools | §6.6, §5.1, §5.2 |
| R3-3 | Complete implementation acceptance checklist, plus an end-to-end scenario from a clean install | `ACCEPTANCE_CHECKLIST.md`, §17, §18 |
| R3-4 | Every feature classified as Real, Lab-only, Monitoring or UI-only | §21 |
| R3-5 | Data-origin rules: no hardcoded operational data; the frontend's existing fixture modules are named and scheduled for removal | §21.3 |
| R3-6 | Frontend–backend integration contract and page → endpoint map; no fallback data on failure | §22, §16.1 |
| R3-7 | Consistency review fixes across both documents (list below) | throughout |

**Consistency fixes made in revision 3:**
- §9.3.3 no longer allows an optional LIVE cache, which would have broken the strict guarantee.
- §9.2: issuer distrust doesn't use the peer read path, because normal tokens are not checked against peers. Its effective point is the ledger commit, and peers push it until they get a receipt.
- §16.1: an analyst can declare a non-recovery incident. `recovery:initiate` is required only for a declaration that requests recovery.
- §14: the gateway's network now actually reaches the coordinator and payment-api.
- The page set is defined (seven pages, §22.2).
- The legacy Next.js dashboard and the advisory analyst are classified (§21).
- The payment test, existing functionality, keeps a real, permissioned route.
- The Go version is pinned consistently everywhere.

**There are no open design decisions.** §20 lists the remaining blockers, which are environmental, not design questions.

**What changed in revision 2** (from your review of revision 1):

| # | Change | Sections |
|---|---|---|
| R2-1 | Operator keys moved **out of the browser** into a separate local signing utility, `reclaim sign`, with an explicit trade-off analysis | §2, §3, §5.1, §6.4, §6.5, §7.2, §16.1, §19, §20 |
| R2-2 | Epoch revocation rule fixed: operator, **or** equivocation proof, **or** 2-of-5 peers. Kept strictly separate from peer membership revocation | §8.4, §9.3, §16.5 |
| R2-3 | The coordinator **resolves roles from the EA-signed directory itself**. Gateway assertions carry no roles and grant nothing | §6.1, §6.4, §16.2 |
| R2-4 | Revocation redesigned with a direct push to the ledger plus write/read quorums. The race you described (two stale peers answering LIVE) is closed, and the exact guarantees are stated | §8.1, §9.3, §12.2, §16, §17 |
| R2-5 | Decisions 3 (relay) and 4 (real Go dependencies, no stand-ins as build evidence) recorded | §15, §17, §20 |

**Scope:** the six approved decisions in your Phase 2 approval, plus the ten "additional architectural requirements".

**Unchanged from the current system:**
- five independent peers
- 3-of-5 quorum
- Ed25519
- libp2p + Noise + GossipSub between peers
- a Go backend built as one binary with one mode per process
- a React frontend
- Docker Compose as the main demo
- a no-Docker local mode

## Contents

1. Design principles and what changes
2. Components and responsibilities
3. Component and communication diagram
4. Trust boundaries
5. Key management
6. Identity, RBAC and the operator gateway
7. Recovery lifecycle (updated)
8. Peer-to-peer cross-check protocol (Option A)
9. Credentials, issuer compromise and revocation
10. Trust Capsule lifecycle
11. Audit integrity
12. Persistent state
13. Policy enforcement (OPA)
14. Deployment profiles: Docker and local
15. Real failure demonstrations
16. API and protocol changes
17. Test strategy
18. Migration plan and phases
19. Deviations from the current architecture, and why
20. Decisions and remaining blockers
21. Functionality classes and data origin
22. Frontend–backend integration contract

---

## 1. Design principles and what changes

**Principles.** Every rule below is enforced by code and covered by a test.
- **No secret is derived from public data.**
  - `DeterministicKey` and the committed seeds are removed from every runtime path.
  - They survive only as fixtures inside `_test.go` files.
- **Nothing is anonymous.**
  - Every service-to-service call uses mTLS with a service identity.
  - Every human action goes through the gateway: login, a session, then RBAC.
- **Default deny.**
  - Unknown route, unknown caller, missing policy, failed policy evaluation, corrupted state, or an unreachable verifier all result in refusal.
- **No single component decides recovery.**
  - Five independent checks must all pass:
    - an operator's signed declaration
    - a different operator's signed approval
    - three distinct peers' signatures, each made after independent verification
    - live non-revocation statements from peers
    - the ledger's own verification of all of the above
  - The coordinator orchestrates and relays. It is not a source of truth.
- **Restricting trust is easier than granting it.**
  - One authorized operator signature may revoke an epoch or distrust an issuer. An equivocation proof, or evidence-backed votes from 2 of 5 peers, may also revoke an epoch (§9.3.1).
  - Granting trust needs two operators and a peer quorum.
- **Simulation is labelled, and nothing displayed is invented.**
  - Lab faults exist only when `RECLAIM_LAB_MODE=true` (off by default).
  - All displayed operational data comes from real backend state (§21).
  - They are marked `simulated: true` in the audit chain and in the UI.
  - Real faults are infrastructure actions: container stop, process kill, network cut.
- **Docker and local differ only in how processes are started.**
  - Same binary, same keys model, same mTLS, same policies, same tests.

**What changes, at a glance:**

| Area | Current | v2 |
|---|---|---|
| Keys | Derived from public labels | Random, generated by `reclaim init`, one secret per service, root-signed membership |
| Service transport | Plain HTTP (mTLS opt-in, unused) | mTLS everywhere, no HTTP listener for services |
| Browser access | Direct to coordinator, no auth | HTTPS operator gateway: login, sessions, RBAC |
| Who decides to recover | Coordinator; peers auto-sign | Operator declaration + different approver + 3 peers that verify both |
| Peer↔peer | Liveness gossip only | Plus signed proposals, votes, conflicts, equivocation proofs and checkpoints |
| Revocation | Coordinator status, unsigned | Signed revocations pushed to the ledger; 3 nonce-bound peer statements; commits fenced against revocation (§9.5) |
| Normal IAM after compromise | Still trusted unless an epoch is active | Signed issuer-compromise statement; key distrusted permanently |
| Credential requests | Anyone with a public digest | mTLS workload identity + capsule evidence; certificate-bound tokens |
| Audit | One in-memory chain; derivable key | Canonical, domain-separated, persisted; checkpoints countersigned and kept by peers |
| State | In memory | Crash-safe write-ahead log per component |
| OPA | Docker only; `embedded` = skipped | The same Rego evaluated in every enforcing service, in both profiles |
| Faults | API flags on peer-5 | Real container, process and network faults; flags only in labelled lab mode |
| Tests | Goroutines in one process | Plus multi-process (local) and multi-container (Compose) system tests |

---

## 2. Components and responsibilities

The binary is still `phoenix` with `PHOENIX_MODE`. One mode is new (`gateway`) and the tooling is new (`reclaim`). `reclaim sign` runs on each operator's own machine.

| Component | Mode | Holds secrets | Responsibility | Must not be able to |
|---|---|---|---|---|
| **Enrollment Authority (EA)** | offline CLI `reclaim ea …` | EA root key | Signs the membership manifest, operator directory, trust configuration and capsule provenance | Run online; no service holds this key |
| **Peer 1–5** | `peer` | Own Ed25519 identity key, own TLS key | Witnesses approved capsules; verifies declarations, approvals, authorizations and policy; signs ≤1 live authorization; gossips cross-checks; stores and acknowledges epoch revocations; answers nonce-bound status queries; countersigns audit checkpoints | Sign for another peer; sign two live authorizations; sign without a valid two-person approval |
| **Coordinator** | `coordinator` | Audit key, TLS key, per-epoch issuer key (memory only) | Orchestrates: stores incidents, forwards requests, collects votes, runs the epoch state machine, issues recovery credentials, writes the audit chain. Resolves operator permissions from the EA directory | Create an authorization peers will sign without signed declaration and approval; activate without 3 votes; hide a committed revocation from the ledger; truncate audit history below a peer-held checkpoint; grant roles |
| **Operator Gateway** | `gateway` (new) | Gateway TLS keys, session secrets, assertion key | Serves the console over HTTPS; logs operators in; RBAC pre-check (OPA); forwards requests to the coordinator over mTLS with a session/request-binding assertion; **relays** signing requests and signatures | Hold or use operator keys; obtain a signature without the operator acting in `reclaim sign`; grant or raise privileges |
| **Operator signing utility** | `reclaim sign` (new; on the operator's machine) | That operator's Ed25519 key (encrypted at rest) | Decodes a canonical request **itself**, displays its security fields, requires explicit confirmation, signs, and returns only the signature and public identity | Be reached by the gateway or browser over any channel (no listener) |
| **Normal IAM** | `normal-iam` | Normal IAM signing key | Issues normal workload JWTs | Influence recovery trust |
| **payment-api** | `payment` | Workload TLS key | The protected workload | Choose its own permissions beyond the capsule and policy |
| **ledger-service** | `ledger` | TLS key, receipt-signing key | The resource service. Independently verifies every credential, the authorization quorum, the approvals, issuer trust and live revocation status; receives revocations directly and returns signed receipts; **serializes transaction commits against trust-state changes** (§9.5) | Trust coordinator status claims without signatures; commit a transaction after a revocation is effective |
| **OPA policy** | library, in gateway, coordinator, peers and ledger | — | Evaluates the same signed Rego bundle everywhere | Be skipped |
| **Console** | static files served by the gateway | **None** | UI only: shows state, prepares requests, displays the canonical payload, relays signatures | Sign anything; act as an authorization source |
| **Prometheus** | as now | — | Metrics, scraped over mTLS (monitoring only, §21) | Influence any decision |
| **Advisory analyst** | inside the coordinator, optional (local Ollama) | — | Advisory incident assessment, labelled as such | Influence any decision; show a canned result when unavailable |
| **Host tooling** | `reclaim init`, `reclaim ea`, `reclaim fault`, `reclaim relay`, `reclaim audit verify` | EA key (only `reclaim ea`, offline) | Setup, enrolment, real fault injection, local partitions, offline audit verification | Be reachable from the browser or gateway |

## 3. Component and communication diagram

```mermaid
flowchart LR
  subgraph Browser["Operator browser"]
    UI["RECLAIM console<br/>(no keys)"]
  end

  subgraph OpHost["Operator machine (outside the browser)"]
    SG["reclaim sign<br/>operator key · human confirmation"]
  end

  subgraph Control["Control plane"]
    GW["Operator gateway<br/>HTTPS · login · sessions · RBAC"]
    CO["Coordinator<br/>orchestration · audit · issuance"]
  end

  subgraph Mesh["Recovery mesh"]
    P1["peer-1"]
    P2["peer-2"]
    P3["peer-3"]
    P4["peer-4"]
    P5["peer-5"]
  end

  subgraph Business["Business plane"]
    IAM["normal-iam"]
    PAY["payment-api"]
    LED["ledger-service"]
    DB[("PostgreSQL")]
  end

  UI -- "HTTPS + session cookie + CSRF" --> GW
  UI -. "copy: canonical request" .-> SG
  SG -. "paste: signature only" .-> UI
  GW -- "mTLS + session assertion (no roles)" --> CO
  GW -- "mTLS: payment test (payment:test)" --> PAY
  CO == "mTLS: proposal / witness / challenge / checkpoint" ==> Mesh
  Mesh == "mTLS: heartbeats · votes" ==> CO
  P1 <-. "libp2p Noise + GossipSub · signed cross-checks" .-> P2
  P2 <-.-> P3
  P3 <-.-> P4
  P4 <-.-> P5
  P5 <-.-> P1
  PAY -- "mTLS: token" --> IAM
  PAY -- "mTLS: recovery credential" --> CO
  PAY -- "mTLS + bound token" --> LED
  LED -- "mTLS: signed authorization (once per epoch)" --> CO
  LED == "mTLS: nonce-bound status from 3 peers" ==> Mesh
  Mesh == "mTLS: revocation push" ==> LED
  LED --> DB
```

**Notes:**
- Gossip forms a full mesh among the five peers; the ring above is only for readability.
- The ledger asks **three peers** for nonce-bound status on every check (§9.3), and commits each transaction inside its trust fence (§9.5).
- **No network path exists between the browser or gateway and `reclaim sign`.** The dashed copy and paste arrows are the operator's own clipboard.

---

## 4. Trust boundaries

```mermaid
flowchart TB
  subgraph TB0["TB0 · Offline root (trusted anchor)"]
    EA["Enrollment Authority key<br/>signs membership, operators, trust config, capsule provenance"]
  end
  subgraph TB1["TB1 · Human operators + their reclaim sign (each trusted only for their own role)"]
    OPR["Recovery Operator key (reclaim sign)"]
    APR["Recovery Approver key (reclaim sign)"]
  end
  subgraph TB2["TB2 · Each peer is its own boundary (≤1 may be Byzantine)"]
    PK1["peer-1 key + state"]
    PK2["peer-2 key + state"]
    PKn["peer-3…5 keys + state"]
  end
  subgraph TB3["TB3 · Coordinator and gateway (untrusted for authorization)"]
    CO2["Coordinator"]
    GW2["Gateway"]
  end
  subgraph TB4["TB4 · Normal IAM (assumed compromisable)"]
    IAM2["normal-iam key"]
  end
  subgraph TB5["TB5 · Resource service (enforcement point)"]
    LED2["ledger-service"]
  end
  EA -->|"signed manifests"| TB2
  EA -->|"signed manifests"| TB5
  EA -->|"signed operator directory"| GW2
  OPR -->|"signed declaration"| CO2
  APR -->|"signed approval"| CO2
  CO2 -->|"relays, cannot forge"| TB2
  TB2 -->|"3 signatures + live status"| LED2
  IAM2 -. "trusted only until a signed compromise statement" .-> LED2
```

What each boundary assumes:
- **TB0** is the bootstrap trust assumption, stated explicitly. Whoever holds the EA key defines membership and operators.
  - The EA key is generated once, used only by the offline `reclaim ea` command, and is **never** mounted into any service.
  - It is independent of normal IAM, so a compromised IAM cannot enrol peers or operators.
- **TB1:** the two-person rule assumes the Operator key and the Approver key are not controlled by the same attacker.
  - The keys live in `reclaim sign` on each operator's own machine, outside the browser and outside TB3.
- **TB2:** quorum safety assumes **at most one Byzantine peer**. Section 8 explains why, and how a second one is detected.
- **TB3:** the coordinator and gateway are treated as *possibly compromised*. They can delay or deny recovery, but cannot authorize it alone.
  - A compromised gateway cannot raise privileges (§6.4) and cannot sign for an operator (§6.5).
- **TB4:** normal IAM is assumed compromisable. That is the premise of the project.
- **TB5:** the ledger is the enforcement point and must itself be uncompromised. A compromised resource service protects nothing, in any design.

---

## 5. Key management

### 5.1 Key inventory

| Key | Algorithm | Generated by | Stored | Mounted into | Rotation |
|---|---|---|---|---|---|
| EA root | Ed25519 | `reclaim init` (once) | `secrets/ea/ea.key` (0600); operator moves it offline | **nothing** | Manual ceremony; new root means a new deployment |
| Peer identity × 5 | Ed25519 | `reclaim init` / `reclaim ea rotate-peer` | `secrets/peer-N/identity.key` | **only** peer-N | `rotate-peer`: new key plus a new manifest version |
| Service TLS × 9 (+ operator gateway) | ECDSA P-256 X.509 | `reclaim init` (service CA) | `secrets/<svc>/tls.{crt,key}` | only that service | `reclaim ea rotate-cert <svc>`; restart the service |
| Service CA | ECDSA P-256 | `reclaim init` | `secrets/ca/ca.key` (offline), `public/ca.crt` | CA key: nothing; cert: all | New CA means reissuing all certificates |
| Normal IAM signer | Ed25519 | `reclaim init` / `rotate-iam` | `secrets/normal-iam/signer.key` | only normal-iam | After compromise: the new key is trusted only through an EA-signed trust-config update |
| Audit signer | Ed25519 | `reclaim init` | `secrets/coordinator/audit.key` | only coordinator | Rotation is written into the chain as a signed key-transition event |
| Epoch issuer | Ed25519 | coordinator, per epoch | **memory only** | — | Dies with the epoch or the process (see §12.4) |
| Gateway session secret | 32 random bytes | gateway at first start | `state/gateway/session.key` | only gateway | Restart and rotate (logs everyone out) |
| Operator signing key | Ed25519 | `reclaim sign init` **on the operator's own machine** | `~/.reclaim/operator.key`, encrypted (PBKDF2-SHA256 600k → AES-256-GCM, passphrase) | **nothing**: never on any server, never in the browser | `reclaim sign rotate` + EA re-enrolment; old key `REVOKED` in the directory |
| Ledger receipt key | Ed25519 | `reclaim init` | `secrets/ledger-service/receipt.key` | only ledger | `rotate-cert`-style; the public key is in the trust config |
| Gateway browser TLS | ECDSA P-256 | `reclaim init` (separate "console CA") | `secrets/gateway/https.{crt,key}` | only gateway | As service TLS |
| Release signing key | Ed25519 (OpenSSH format) | the maintainer, once, offline (`ssh-keygen -t ed25519`) | offline, **never** in `secrets/` or any deployment | nothing | EA-signed trust-config update (§6.6) |

**Rules:**
- Randomness comes only from `crypto/rand`.
- `reclaim init` refuses to overwrite an existing `secrets/` directory.
- No private key is printed or logged.
- Private files are `0600` on Linux. On Windows the tool sets an ACL limited to the current user and verifies it.
- Every service checks at startup that:
  - its own key matches its entry in the signed manifest
  - the manifest signature verifies against the EA public key
  - the manifest version is ≥ the highest version it has stored (anti-rollback)

  Any failure means refusing to start.
- **No fallback exists.** A missing key file, bad permissions or a manifest mismatch is a startup error in both profiles.

### 5.2 Signed documents from the EA

All four are canonical JSON, signed in domain `reclaim/v2/ea/<type>`, versioned and anti-rollback:

- **Membership manifest:** `version`, `peers[{id, public_key, libp2p_id, capabilities: [WITNESS, SIGNER, OBSERVER], status: ACTIVE|REVOKED, revoked_at, reason}]`, `threshold: 3`, `issued_at`.
  - A peer marked `REVOKED` signs nothing that counts, anywhere.
  - `OBSERVER` peers gossip and verify but cannot vote.
  - Exactly five SIGNER-capable slots; the threshold stays fixed at 3.
- **Operator directory:** `version`, `operators[{id, display_name, roles[], signing_public_key, password_verifier, status}]`.
  - The password verifier is PBKDF2-SHA256, 600,000 iterations, using Go's standard `crypto/pbkdf2`.
- **Trust configuration:** trusted normal-IAM keys (`kid`, public key, `not_before`), the release signing key fingerprint (§6.6), the ledger receipt public key, the policy bundle hash, workload role definitions, maximum epoch lifetime (10 min), maximum credential TTL (120 s), clock-skew bound (30 s).
- **Capsule provenance:** see §10.

### 5.3 Enrolment, rotation, removal and replacement

| Operation | Command (EA holder) | What changes | Who verifies |
|---|---|---|---|
| Initial enrolment | `reclaim init` | Generates every key; manifest v1, directory v1 and trust config v1 | Every service at start |
| Peer key rotation | `reclaim ea rotate-peer peer-3` | New key for peer-3; manifest v+1 lists the new key; old key `REVOKED` from that version | Peers, coordinator, ledger (anti-rollback) |
| Peer removal or compromise | `reclaim ea revoke-peer peer-3 --reason …` | Manifest v+1 with peer-3 `REVOKED` | Same; with 4 active signers the threshold is still 3 |
| Replacement peer | `reclaim ea enroll-peer peer-3` | New key and new TLS certificate; status `ACTIVE` | Same |
| Operator enrolment | `reclaim ea enroll-operator alice --roles RecoveryApprover --key <public key from alice's reclaim sign init>` | Directory v+1 with alice's roles and signing public key. Beforehand, the EA holder reads the release-key fingerprint out to alice; she verifies her `reclaim` download (§6.6), and the verified hash goes in the enrolment notes | Gateway, coordinator, peers, ledger |
| IAM key rotation | `reclaim ea trust-iam-key --kid normal-iam-2 --pub …` | Trust config v+1 | Ledger |

- Every change is written to the audit chain as `MEMBERSHIP_CHANGED`, `OPERATOR_DIRECTORY_CHANGED` or `TRUST_CONFIG_CHANGED`, with the document hash.
- **During an IAM compromise nothing changes in this table.** No EA operation depends on normal IAM.
- **Distribution.** Signed documents are files.
  - Docker: placed in a shared read-only `public/` mount.
  - Local: placed in `deploy/public/`.
  - Services reload them on `SIGHUP` or a file-change poll and accept a new version only if it verifies and is newer.
  - Peers additionally gossip the hash of their current manifest version and refuse to vote while they see a newer one they haven't loaded.

---

## 6. Identity, RBAC and the operator gateway

### 6.1 Human RBAC matrix

| Permission | Sys Admin | Security Analyst | Recovery Operator | Recovery Approver | Auditor |
|---|:-:|:-:|:-:|:-:|:-:|
| `incident:view` | ✓ | ✓ | ✓ | ✓ | ✓ |
| `incident:declare` | | ✓ | ✓ | | |
| `issuer:declare-compromise` | | ✓ | | | |
| `recovery:initiate` | | | ✓ | | |
| `recovery:approve` | | | | ✓ | |
| `recovery:revoke` | | ✓ | ✓ | ✓ | |
| `peer:view` | ✓ | ✓ | ✓ | ✓ | ✓ |
| `peer:manage` (prepare manifest change; the EA must sign it) | ✓ | | | | |
| `audit:read` | ✓ | ✓ | ✓ | ✓ | ✓ |
| `audit:verify` | ✓ | ✓ | | | ✓ |
| `policy:manage` (prepare; the EA must sign) | ✓ | | | | |
| `simulation:run` (lab mode only) | ✓ | ✓ | | | |
| `payment:test` (make payment-api perform one real ledger transaction) | | ✓ | ✓ | | |

**Rules enforced in code, at the gateway, the coordinator and the peers:**
- **R1. No self-approval.** The approver's operator ID must differ from the initiator's, and so must the signing keys. Checked by the gateway, the coordinator, every peer and the ledger.
- **R2. No admin bypass.** System Administrator has neither `recovery:approve` nor `recovery:initiate`, and no role can skip the peer quorum. A single human cannot hold both Operator and Approver.
  - Directory validation rejects that combination.
  - It also rejects anyone holding `recovery:approve` together with `incident:declare`.
- **R3. Auditor is read-only.** Enforced by the absence of any write permission.
- **R4. Default deny.** Any route without an explicit permission mapping returns 403.
- **R5. The frontend is not the source of truth.** The UI receives `GET /auth/session` (operator, roles, permissions) only to hide or disable controls.
- **R6. Roles come only from the EA-signed operator directory, resolved independently by every enforcing component.**
  - The gateway checks permissions first, as a pre-check for a fast, friendly error.
  - The coordinator then **looks up the operator ID in its own verified copy of the directory** and evaluates `operator.rego` on those roles.
  - Peers and the ledger do the same for every operator signature they verify.
  - Gateway assertions carry **no roles**. A role-like field in any assertion is ignored, and its presence is logged as an anomaly.

### 6.2 Peer capabilities

**A peer counts toward quorum only if all of these hold, checked independently by peers and the ledger:**
- registered in the current manifest
- status `ACTIVE`
- holds the `SIGNER` capability
- not quarantined by a verified equivocation proof (§8.4)
- a fresh identity challenge within 8 s (coordinator and gossip liveness)
- the signature verifies in domain `epoch-vote/v2`
- the vote is bound to the exact authorization hash, epoch ID, incident ID, approval hash, capsule hash and expiry

**Capabilities:**
- `WITNESS` is needed to witness capsules.
- `OBSERVER` is needed only to verify and gossip.

### 6.3 Workload RBAC

| Workload role | Permissions | Bound to |
|---|---|---|
| PaymentService | `ledger:read`, `ledger:write` | mTLS identity `payment-api` |
| ReadOnlyService | `ledger:read` | mTLS identity (an optional `reporting-api` demo workload) |
| RecoveryService | none on the ledger; may call only `POST /v2/credentials` | the recovery credential path |

- Workload roles live in the EA-signed trust configuration, not in tokens.
- The ledger computes permissions as **(role permissions from trust config) ∩ (permissions in the token) ∩ (capsule allowed actions) ∩ (epoch-authorized scope)**.
- A token claiming more is rejected, not trimmed.
- A workload requesting permissions outside its role is denied **before** issuance.

### 6.4 Operator gateway

- **Transport:** HTTPS (TLS 1.3) on `:8443`, with the console CA certificate.
  - Docker publishes it on `127.0.0.1:8443`. Local mode uses the same port.
  - The user trusts `public/console-ca.crt` once (documented), or accepts the warning.
- **Login:** username and password checked against the EA-signed directory.
  - Login is rate-limited per account and per IP.
  - After 10 failures in 15 minutes the account locks for 15 minutes.
  - The login password proves only *who is using the console*. It never authorizes a security decision by itself (see the two tiers below).
- **Sessions:**
  - 256-bit random ID, stored server-side
  - cookie `__Host-reclaim` with `Secure; HttpOnly; SameSite=Strict; Path=/`
  - idle timeout 15 min, absolute timeout 8 h
  - rotated at login
- **CSRF:** a synchronizer token in a header on every state-changing request; the `Origin` header must equal the gateway origin.
- **Forwarding to the coordinator (correction A).** The gateway calls the coordinator over mTLS as identity `gateway`. It attaches a **session assertion**:

  `{operator_id, session_id, auth_time, request_method, request_path, request_body_hash, iat, exp (≤ 30 s), nonce}`

  This is signed with the gateway assertion key (domain `reclaim/v2/gateway/assertion`).
  - **It contains no roles or permissions.**
  - The coordinator checks:
    1. the mTLS identity is `gateway`
    2. the assertion signature, expiry and nonce (persisted replay cache)
    3. that `request_*` matches the actual request it received
    4. **the operator ID exists and is `ACTIVE` in the coordinator's own verified copy of the EA directory**
    5. `operator.rego` over *the directory's* roles for that ID

    Any mismatch is denied and audited as `GATEWAY_ASSERTION_REJECTED`.
- **Two tiers of operation.** A compromised gateway can impersonate a logged-in operator **only for tier 1**.

| Tier | Operations | What authorizes it | Effect of a compromised gateway |
|---|---|---|---|
| **1. Session-authorized** | Views (`*:view`, `audit:read`), `audit:verify`, preparing signing requests, the payment test (`payment:test`), lab simulations (lab mode only) | Session assertion + the receiving service's own directory lookup (coordinator, or payment-api for the payment test) | Can read data visible to some enrolled operator; can trigger payment tests (real ledger transactions, each fully checked by the ledger, using only credentials payment-api legitimately holds); can run **lab** simulations if lab mode is on. Cannot change trust |
| **2. Signature-authorized** | Declare incident, approve, reject, revoke epoch, declare issuer compromise | The **operator's own signature** made in `reclaim sign`, verified by the coordinator **and** independently by peers and the ledger against the directory | Can't forge one. Can only withhold or delay a request |

- **The browser and gateway never hold or receive** operator private keys, peer keys, service certificates, the EA key, issuer keys or the audit key.

### 6.5 Operator signing utility (`reclaim sign`)

**Why not browser keys.** With WebCrypto non-extractable keys, malicious JavaScript can't *export* the key, but it can still *use* it. JavaScript served by a compromised gateway runs in the same origin as the key, so it could call `crypto.subtle.sign` on any payload whenever the operator has the page open, with nothing visible to the operator. "Non-extractable" protects against theft, not misuse. Your concern is correct, so browser-held operator keys are **dropped**.

**Design.**
1. **Setup:**
   - `reclaim sign init` on the operator's own machine generates an Ed25519 key with `crypto/rand`.
   - The key is encrypted under a passphrase (PBKDF2-SHA256 with 600k iterations, then AES-256-GCM) and stored in `~/.reclaim/operator.key`.
   - The tool prints the public key and its fingerprint (not the private key) for EA enrolment.
2. **Request:**
   - The console asks the coordinator, through the gateway, to prepare a request.
   - The coordinator returns a **canonical signing request**: `{domain, payload (canonical JSON), payload_hash, short_code}`.
   - The console shows it in readable form **and** as one text block (`RECLAIM-SIGN-REQUEST-v2:` followed by base64url).
3. **Transfer:** the operator copies the block into `reclaim sign` (pasted in, or `reclaim sign --file request.txt`).
   - **There is no network listener, no URL handler, no browser extension and no localhost port.**
   - The gateway and the browser have *no way to reach the signer*, so they cannot request a signature silently or at all.
4. **Independent display and checks.** The utility decodes and **re-canonicalizes the payload itself**, and recomputes the hash. It refuses anything that is not:
   - a known signing domain, with every required field present
   - `expires_at` in the future and ≤ 10 min after `created_at`
   - scope inside the limits of the local copy of the EA-signed trust config (`reclaim sign` verifies the EA signature)
   - an approval for a declaration made by a different operator than the one signing

   It then shows, from its own decoding:
   - action (DECLARE / APPROVE / REJECT / REVOKE / ISSUER-COMPROMISE)
   - incident ID and type, epoch ID
   - capsule hash: first and last 8 characters, plus a 4-word fingerprint
   - workloads, resources, credential TTL
   - created and expiry times in **local time and UTC**
   - the initiator (for approvals)
   - the `short_code` (6 characters of the payload hash)
5. **Explicit confirmation:**
   - The operator must **type the incident ID**, then enter the passphrase.
   - There is no default "yes" and no auto-confirm flag. In non-interactive mode the tool refuses.
6. **Output:** `RECLAIM-SIGNATURE-v2:` followed by base64url of `{domain, payload_hash, operator_id, key_fingerprint, signature}`.
   - Only the signature and public identity information, as you required.
   - The operator pastes it back into the console.
7. **Verification:** the coordinator, every peer and the ledger verify the signature against the operator's key **in the EA directory**, and the role (R6) and separation of duties (R1) from the directory.
8. **Cross-check between the two humans (optional, recommended).** The approver confirms the `short_code` with the initiator over a separate channel (phone or chat). This defeats a gateway that shows the approver a different declaration than the one the initiator made.

**Alternatives evaluated:**

| Option | Silent signing possible? | Malicious JS can trigger prompts? | Usability | Verdict |
|---|---|---|---|---|
| A. Browser WebCrypto key (rev. 1) | **Yes** (no visible prompt) | — | Best | **Rejected** |
| B. Local signer with a localhost HTTP bridge (hardware-wallet style) | No (human confirmation required) | **Yes**: malicious JS can spam requests; DNS-rebinding and port-scanning surface | Good (one click, then confirm) | Rejected for now: it creates the channel you asked to avoid |
| **C. Local signer, copy/paste, no listener** | **No** | **No**: nothing can reach it | Moderate (two pastes, typed ID, passphrase) | **Chosen** |
| D. Hardware security key (FIDO2/WebAuthn) | No | Yes (but needs a touch) | Good | FIDO2 can't display the payload on the device, so the human approves blind. PIV/OpenPGP cards need non-stdlib libraries. Future option |

**Trade-offs of option C:**

**Gains:**
- The private key never touches the browser, the gateway or any server.
- No component can initiate signing.
- The human sees fields decoded by **independent code**, not by a page that may be compromised.
- Signatures are bound to the exact payload, domain and expiry, so a signature can't be reused for another action.

**Costs:**
- Every signed action needs two clipboard transfers, a typed incident ID and a passphrase. That is about 20–40 s per action, compared with a click.
- Each operator needs the `reclaim` binary on their own machine. It is the same binary as the project's tooling, built for Windows, macOS and Linux.
- It doesn't work on phones.
- Lost key or passphrase: re-enrolment by the EA holder.

**What it does not prevent:**
- An operator who signs a **legitimate-looking but wrong** request. The utility shows true values, but a human can still approve a real request they shouldn't. The second operator, peer policy checks and the short-code cross-check reduce this.
- **A compromised operator machine.** The signer is only as safe as the device it runs on; that's T3 in the threat model.

**Recommended practice:**
- Run `reclaim sign` on a different device from the browser where possible (any laptop or VM).
- On the same machine it is still a separate process, unreachable from the browser.

### 6.6 Authenticity and integrity of the `reclaim sign` binary (final requirement 2)

The signer protects the operator key only if the operator runs a genuine binary. A tampered `reclaim` could show one request and sign another. Operators must therefore verify the binary **with tools other than the binary itself**.

**Release artifacts.** Each tagged release publishes the following:
- `reclaim` and `phoenix` binaries for `windows/amd64`, `darwin/amd64`, `darwin/arm64` and `linux/amd64`
- `SHA256SUMS`, one line per artifact
- `SHA256SUMS.sig`, a signature over `SHA256SUMS`
- `RELEASE_KEY.pub`, also committed in the repository root

**How releases are built:**
- From a **signed git tag** on the release branch.
- With the pinned Go version (decision 4), `CGO_ENABLED=0`, `-trimpath`, `-buildvcs=true` and `-ldflags="-buildid="`, so builds are **reproducible**.
- Two independent builds must give byte-identical SHA-256 hashes: the CI build and a build on the maintainer's own machine. Any mismatch blocks the release.
- The release CI fails if any binary contains test-only code: failpoints, lab-build double-voting, or fixtures.

**Release signing key:**
- An Ed25519 key in OpenSSH format. The signature is made with `ssh-keygen -Y sign -n reclaim-release`.
- **Separate** from the EA root key, from every operator key and from every service key. It is kept offline by the maintainer.
- In this project the same person may hold both the EA key and the release key. That is documented as a residual risk, not hidden.
- Its fingerprint is published in three independent places:
  - `RELEASE_KEY.pub` and the README
  - the EA-signed trust config (`release_signing_key`)
  - read out by the EA holder to each operator during enrolment (§5.3)
- Rotation: a new key is introduced through an EA-signed trust-config update that marks the old key retired. Current releases are re-signed.

**Operator verification, before first use and before every update** (standard tools only):

```
# 1. Verify the checksum file's signature (OpenSSH ≥ 8.1; built into Windows 10+, macOS and Linux)
ssh-keygen -Y verify -f allowed_signers -I reclaim-release -n reclaim-release \
           -s SHA256SUMS.sig < SHA256SUMS
# 2. Verify the binary against the checksum file
sha256sum -c SHA256SUMS --ignore-missing                          # Linux
shasum -a 256 -c SHA256SUMS --ignore-missing                       # macOS
Get-FileHash .\reclaim-windows-amd64.exe -Algorithm SHA256         # Windows: compare by eye
# 3. Compare the release-key fingerprint with the one the EA holder read out at enrolment
ssh-keygen -lf RELEASE_KEY.pub
```

- `allowed_signers` contains one line: `reclaim-release <RELEASE_KEY.pub contents>`.
- **Optional, strongest check:** build from the signed tag with the pinned toolchain and compare the hash (reproducible build).
- **Optional extra:** a GitHub build-provenance attestation, checked with `gh attestation verify`. It is supplementary, not required.

**What the binary does and does not do:**
- `reclaim sign` makes no network connections and has no auto-update. An update is a new download, verified the same way.
- `reclaim sign version` prints the version and the embedded build information. That output is **informational only**: a tampered binary could print anything, so it is not a verification step.
- The enrolment checklist (§5.3) records that the operator verified the release, and which hash they verified. This is a procedural record in the EA enrolment notes.

**Remaining limitations:**
- **First contact:** an operator who obtains the fingerprint from a source the attacker controls verifies against the attacker's key. That's why the fingerprint is read out at enrolment.
- **Compromise of the maintainer's machine *and* the release key.** Reproducible builds by a second party reduce this.
- **Trust in the Go toolchain and module checksums** (`sum.golang.org`).
- **Malware on the operator's machine** can replace the binary after verification (T3).

## 7. Recovery lifecycle (updated)

### 7.1 States

```mermaid
stateDiagram-v2
  [*] --> DECLARED: operator-signed declaration
  DECLARED --> APPROVED: different approver signs approval
  DECLARED --> REJECTED: approver rejects / declaration expires
  APPROVED --> VOTING: coordinator publishes proposal to peers
  VOTING --> AUTHORIZED: 3 distinct valid peer votes
  VOTING --> FAILED: approval or proposal expired / conflict detected
  AUTHORIZED --> ACTIVE: ledger-verifiable, issuer key live
  ACTIVE --> DEGRADED: fewer than 3 eligible peers
  DEGRADED --> ACTIVE: quorum restored
  ACTIVE --> REVOKED: signed revocation
  DEGRADED --> REVOKED: signed revocation
  AUTHORIZED --> REVOKED: signed revocation
  VOTING --> REVOKED: signed revocation
  ACTIVE --> EXPIRED: expiry
  DEGRADED --> EXPIRED: expiry
  AUTHORIZED --> EXPIRED: expiry
  VOTING --> EXPIRED: expiry
  ACTIVE --> ISSUER_LOST: coordinator restart
  REVOKED --> [*]
  EXPIRED --> [*]
  FAILED --> [*]
  REJECTED --> [*]
  ISSUER_LOST --> [*]
```

**Changes from today:**
- `DECLARED` and `APPROVED` are new.
- `REVOKED` is reachable from `VOTING` and `AUTHORIZED`. Today, equivocation forces it by bypassing the state machine.
- `ISSUER_LOST` is new (§12.4).
- The `REVOKING` intermediate state is removed: a revocation is a single signed fact.
- Expiry goes through `Transition`.
- **Every** status write goes through `recovery.Transition`. A test fails if any other code assigns `Status`; it scans the source for direct assignments.
- Terminal states are final. A new recovery needs a new declaration, a new approval and a new epoch ID.

### 7.2 Sequence

```mermaid
sequenceDiagram
  autonumber
  participant Op as Recovery Operator (console + reclaim sign)
  participant Ap as Recovery Approver (console + reclaim sign)
  participant GW as Gateway
  participant C as Coordinator
  participant P as Peers 1-5
  participant L as Ledger
  participant W as payment-api
  Op->>GW: prepare declaration {incident, type, evidence hashes, capsule hash, scope, requested_expiry}
  GW->>C: forward (mTLS + session assertion, no roles)
  C-->>Op: canonical signing request (via GW)
  Op->>Op: reclaim sign: decode, show, typed confirmation, sign
  Op->>GW: signature only
  GW->>C: forward
  C->>C: verify signature + roles from EA directory → DECLARED, audit
  Ap->>GW: prepare approval {declaration_hash, epoch_id, capsule_hash, scope, expires_at}
  C-->>Ap: canonical signing request (via GW)
  Ap->>Ap: reclaim sign (checks approver ≠ initiator, shows short code)
  Ap->>GW: signature only
  GW->>C: forward
  C->>C: verify signature, approver role from directory, approver ≠ initiator
  C->>C: APPROVED, build authorization (binds approval hash), audit
  C->>P: Proposal {authorization, declaration, approval} (mTLS)
  P->>P: verify EA manifest, operator sigs + roles + R1, OPA recovery.rego, capsule witnessed + provenance, lifetime, no conflicting live authorization
  P-->>P: gossip PROPOSAL_SEEN (signed)
  P->>P: durably record vote (fsync) then sign
  P-->>C: vote (epoch-vote/v2)
  P-->>P: gossip VOTE (signed)
  C->>C: 3 distinct valid votes → AUTHORIZED → ACTIVE, audit
  W->>C: credential request (mTLS payment-api, evidence)
  C->>C: OPA workload.rego, capsule match, epoch usable
  C-->>W: token bound to W's certificate (cnf x5t-S256 thumbprint), TTL ≤ 120 s
  W->>L: transaction + token + Idempotency-Key (mTLS)
  L->>C: GET signed authorization bundle (once per epoch, cached, immutable)
  L->>L: pre-checks: 3 sigs, declaration, approval, R1 (roles from directory), scope, cnf
  L->>P: nonce-bound status from 3 peers (mTLS)
  L->>L: trust fence (shared): re-check revocations and issuer trust, nonce age ≤ 2 s, TTL, skew
  L->>L: commit transaction (durable), leave fence
  L-->>W: 201 {txn_seq} or 403
```

**Bindings.** The authorization hash covers every field below, so a signature over one epoch can't be reused for another:
- `epoch_id`
- `incident_id`
- `declaration_hash`
- `approval_hash`
- `trust_snapshot_hash` (the capsule)
- workloads
- resources
- `max_credential_ttl`
- `created_at`, `expires_at` (≤ 10 min, checked with a ±30 s skew bound)
- `issuer_public_key`
- `membership_version`

**Lifetimes:**
- A declaration expires after 15 min if not approved.
- An approval expires at the epoch's `expires_at`. An expired approval can't be used to start voting.

---

## 8. Peer-to-peer cross-check protocol (Option A)

Transport is unchanged: libp2p, Noise, and a membership gater (only registered `libp2p_id`s connect). New GossipSub topic: `reclaim/v2/recovery`.

### 8.1 Messages

All messages are signed by the sender's peer identity key in domain `reclaim/v2/gossip/<type>`, carry `{sender, seq, sent_at, nonce, membership_version}`, and are rejected on any of the following:
- bad signature
- unknown or revoked sender
- `seq` ≤ the last seen for that sender (persisted)
- `|sent_at − now| > 30 s`
- duplicate `nonce`
- oversize: more than 32 KB

| Type | Body | Purpose |
|---|---|---|
| `PROPOSAL_SEEN` | `epoch_id, authorization_hash, approval_hash, expires_at` | "The coordinator showed me this proposal" |
| `VOTE_CAST` | `authorization_hash, vote_signature` | Lets every peer see every vote |
| `CONFLICT` | two signed `PROPOSAL_SEEN` or `VOTE_CAST` statements with overlapping validity | Evidence that conflicting live authorizations exist |
| `EQUIVOCATION_PROOF` | two `VOTE_CAST` statements by the **same** peer for different live authorizations | A self-verifying proof of misbehaviour |
| `EPOCH_REVOCATION` | one epoch-revocation statement (§9.3) and its evidence | Spreads epoch revocations. Never used for peer membership |
| `PEER_REVOCATION_VOTE` | `epoch_id, authorization_hash, evidence_type, evidence_hash` | One peer's half of a 2-of-5 epoch revocation |
| `REVOCATION_ACK` | `revocation_hash, epoch_id, stored_at` | "I have durably stored this revocation." Counts toward commit (§9.3) |
| `REVOCATION_DIGEST` | `count, sha256(sorted revocation hashes)` every 5 s | Anti-entropy: a peer that differs fetches the missing items |
| `REVOCATION_FETCH` / `_ITEMS` | requested hashes / statements | Anti-entropy transfer |
| `MANIFEST_SEEN` | `membership_version, manifest_hash` | Spreads awareness of new EA manifests (the manifests themselves are files) |
| `CHECKPOINT_SIG` | `audit seq, head_hash` | Peer countersignature of an audit head (§11) |
| `HELLO`, `HEARTBEAT` | as today | Liveness |

### 8.2 Peer rules (each enforced from the peer's own durable state)

1. **One live authorization at a time.** A peer signs authorization *H* only if it has not signed (nor seen 3 votes for) any other authorization *H′* whose validity overlaps *H*'s, unless *H′* has a verified epoch revocation (ER, §9.3) or is past its expiry. This holds across restarts (§12).
2. **Same epoch ID, same authorization.** If a peer has seen `PROPOSAL_SEEN` for epoch *E* with hash *H*, it refuses any other hash for *E*, and gossips `CONFLICT`.
3. **Settling time.** After receiving a proposal, a peer waits 1 s for gossip before signing, then re-checks rules 1 and 2. This makes parallel proposals visible.
4. **Equivocation.** Any peer holding two `VOTE_CAST` messages from peer *X* for overlapping different authorizations builds an `EQUIVOCATION_PROOF`. Every component that verifies it:
   - treats *X* as quarantined
   - revokes both authorizations
   - writes it to the audit chain

   This **replaces** the cooperative lab flag as the real compromise detector.
5. **Stale or replayed messages** are dropped by the checks in §8.1.

### 8.3 Safety argument (what is and isn't guaranteed)

- **Quorum intersection.** Any two sets of 3 out of 5 share at least one peer.
- **With every peer honest,** two conflicting live authorizations can never both reach 3 votes. Rule 1 holds on every peer, and some peer would have to sign both.
- **With one Byzantine peer** sitting in the intersection, both could reach 3. But that peer must sign two conflicting votes, which the honest peers gossip.
  - The result is an `EQUIVOCATION_PROOF`: both epochs are revoked everywhere the proof arrives, including the ledger, by direct push and through peer status (§9.3, §9.5).
  - **Residual risk:** during a network partition, the proof reaches the ledger only when the partition heals or the ledger polls a peer that holds it. The exposure is bounded by epoch expiry (≤ 10 min).
- **With two or more Byzantine peers plus a malicious coordinator,** they still need **one honest signature**, which requires a valid two-person approval. They cannot authorize an *unapproved* recovery. They *can* push a second approved-looking epoch only if both operators were deceived or compromised.
- **Partitions.** A side holding ≤2 peers cannot authorize anything. The side holding ≥3 can, and only one side can hold ≥3. The coordinator being on the minority side means no recovery, which is fail-safe.

### 8.4 Peer quarantine and membership revocation (separate from epoch revocation)

These are **two different mechanisms**, with different documents, signers, signature domains, storage and effects.

| | Peer membership revocation / quarantine | Recovery epoch revocation (§9.3) |
|---|---|---|
| What it changes | Whether a **peer's key counts at all** | Whether one **epoch** (one authorization hash) may be used |
| Authority | EA-signed manifest (`REVOKED`); or an `EQUIVOCATION_PROOF` (quarantine) | Operator with `recovery:revoke`; or an `EQUIVOCATION_PROOF` against one of the epoch's signers; or 2-of-5 `PEER_REVOCATION_VOTE`s |
| Domain | `reclaim/v2/ea/membership` | `reclaim/v2/operator/epoch-revocation`, `reclaim/v2/peer/epoch-revocation-vote` |
| Lifted by | A new EA manifest (re-enrolment with a new key). Never by `reset` | Never. A revoked epoch is final; recovery needs a new epoch |
| Stored in | Every component's manifest store (anti-rollback) | Revocation set of each peer and of the ledger |

**How they interact.** Neither mechanism triggers the other implicitly.
- When a peer is quarantined or its membership is revoked, its signatures stop counting everywhere.
- The ledger recounts each epoch's signatures against the **current** manifest. An epoch left with fewer than 3 countable signers is unusable, even without an epoch revocation.
- An `EQUIVOCATION_PROOF` is one piece of evidence that is **separately** valid for both mechanisms: it quarantines the peer and revokes the conflicting epochs. Each effect is recorded as its own audit event.

In lab mode, `reset` clears lab flags and simulated state only. It never changes membership, quarantine or revocation, and it is audited as simulated.

## 9. Credentials, issuer compromise and revocation

### 9.1 Distinguishing incident types (Part 7)

| Signal | Source | Effect on trust |
|---|---|---|
| IAM unavailable (health or timeout) | Coordinator **and** ledger probes | Records `IAM_UNAVAILABLE` (observation only). No trust change. Cached tokens follow normal expiry |
| IAM misconfiguration (bad `kid`, wrong audience, clock) | Ledger verification failures | Records `IAM_TOKEN_ANOMALY`; alerts; no trust change |
| Suspicious administrative activity | Operator or analyst input with evidence references | `INCIDENT_DECLARED` type `SUSPICIOUS_ACTIVITY`; no trust change by itself |
| Signing-key compromise suspected or confirmed | **Signed `ISSUER_COMPROMISE` statement** by a Security Analyst (`issuer:declare-compromise`) | **Trust change:** the ledger distrusts that IAM key from then on |
| Simulated compromise | Lab mode only | Marked `simulated: true` |

- A healthy health check does not prove IAM is safe, and a failed one does not prove compromise.
- The only trust change comes from a signed declaration.
- No automatic "AI detection" claim. The analyst remains advisory and is labelled as such.

### 9.2 Issuer compromise (fixes Critical #7)

- **Statement:** `ISSUER_COMPROMISE {issuer: "normal-iam", kid, distrust_from (≤ now), reason, evidence_hashes, incident_id}`, signed by a Security Analyst key.
- **Delivery:**
  - The gateway sends it to the coordinator.
  - The coordinator relays it to the ledger and to the peers.
  - Peers gossip it, and **every peer that stores it pushes it to the ledger and retries until it has a receipt**. The coordinator therefore cannot suppress it.
  - The ledger also pulls the revocation and distrust digest from one random peer every 5 s and fetches anything it lacks.
- **Effective point.** Normal-IAM tokens are **not** checked against peers (that would make normal operation depend on the peer mesh). Issuer distrust is therefore effective from the moment the **ledger commits it** (`E_L`, §9.5), and from then on G-T1 applies.
  - The analyst's console shows `PENDING` until the ledger's receipt arrives.
- **Ledger behaviour:**
  - The ledger verifies the statement against the operator directory and stores it **durably**.
  - It then rejects **every** token whose `kid` matches, **regardless of `iat`**: an attacker with the key can backdate tokens, so issue time proves nothing.
  - This covers:
    - before any epoch
    - during voting
    - during an active epoch
    - **after epoch expiry**
- **Re-trusting normal IAM:** the compromised `kid` is never re-trusted. A new IAM key becomes trusted only through an EA-signed trust-config update.
- **Effect of distrust alone.** Restricting needs one signature, because it is the safe direction. While the issuer is distrusted and no epoch is active, the workload has **no** credentials. That is the intended fail-safe; recovery is how service is restored.
- **Scope of the claim:** this applies to every resource service that enforces the trust state. In this prototype that is **only the ledger**, and the documentation will say so. No "global revocation" is claimed.

### 9.3 Epoch revocation (fixes N4 and the propagation race)

#### 9.3.1 What counts as a revocation

An epoch-revocation statement **ER** is `{epoch_id, authorization_hash, reason, revoked_at, evidence}` and is valid if **one** of these holds:
- **(a)** it is signed by an operator whose directory roles include `recovery:revoke` (domain `operator/epoch-revocation`)
- **(b)** it carries an `EQUIVOCATION_PROOF` against one of the epoch's signers (self-verifying)
- **(c)** it carries `PEER_REVOCATION_VOTE`s from **two distinct** ACTIVE peers, each citing evidence the peer verified itself:
  - a conflicting authorization
  - a signer quarantined
  - the capsule invalidated
  - an issuer-compromise statement that conflicts with the declaration

A single peer cannot revoke. A peer revocation vote with no evidence it can show is not counted.

#### 9.3.2 Propagation: push and pull

1. **Push.** Whoever first holds a valid ER sends it directly over mTLS:
   - the coordinator to all five peers **and** the ledger
   - each peer, on first storing it, to the ledger **and** to gossip
2. **Durable acknowledgements.** Each peer that stores the ER:
   - fsyncs it
   - signs `REVOCATION_ACK`, gossips it and returns it to the sender
   - from then on, always includes the ER in its status answers
3. **Ledger receipt.** The ledger verifies the ER, fsyncs it and returns a signed `REVOCATION_RECEIPT {revocation_hash, epoch_id, received_at}` (domain `ledger/revocation-receipt`).
4. **Anti-entropy.** Every 5 s, each peer gossips `REVOCATION_DIGEST`. Peers with a different digest fetch the missing ERs. A peer that withholds or selectively forwards therefore can't stop the other connected honest peers from converging.
5. **Ledger anti-entropy.** Every 5 s, the ledger pulls `REVOCATION_DIGEST` from one random peer and fetches any items it lacks.
6. **The revoker sees progress**, computed from the acks and receipts it has received. A state is shown only once its guarantee (§9.3.4, §9.5.3) actually holds:
   - `PENDING`: no guarantee yet
   - `EFFECTIVE AT LEDGER`: a receipt has arrived. Shows `fence_txn_seq` (G-R1/G-T1)
   - `EFFECTIVE (3-peer commit)`: 3 acks have arrived **and** 2 s (Δ_read) have passed since the third (G-R2/G-T2)
   - `EFFECTIVE, BYZANTINE-TOLERANT`: the same with 4 acks (G-R3/G-T2)

#### 9.3.3 Ledger verification rule (every request using a recovery credential)

1. If the ledger holds any valid ER, `EQUIVOCATION_PROOF` or issuer distrust affecting this epoch or token, **reject**.
2. Query peers **directly** over mTLS, picked at random, until it has **R = 3** valid status statements from distinct peers that are ACTIVE and not quarantined. It tries all five peers if needed, with a 500 ms timeout each and the queries made in parallel.
   - Each query carries a fresh 128-bit **nonce** chosen by the ledger.
3. A status statement is `{nonce, epoch_id, authorization_hash, state: LIVE|REVOKED|UNKNOWN, revocations: [full ERs for this epoch], revocation_digest, membership_version, peer_time}`, signed in domain `peer/status`. It is **valid** only if:
   - the signature verifies
   - the nonce equals the one sent
   - `membership_version` equals the ledger's
   - `|peer_time − ledger_time| ≤ 30 s`

   This makes a statement **fresh by construction**: it can't be replayed, even by the coordinator.
4. If any statement contains an ER the ledger can verify, store it, return a receipt to that peer, and **reject**.
   - A peer that answers `REVOKED` without verifiable evidence is counted as not LIVE and the anomaly is logged. A single peer can't revoke by saying so.
5. **Accept** only if all 3 valid statements say `LIVE` for the **exact** authorization hash.
6. If fewer than 3 valid statements can be obtained, **reject** with `503 revocation status unavailable`. The ledger fails closed.
7. **LIVE is never cached.** Every request queries again, and its 3 statements must be at most 2 s old at commit time (§9.5). No configuration option exists to change this.

#### 9.3.4 Exact guarantees

| ID | Condition | Guarantee | Basis |
|---|---|---|---|
| **G-R1** | The ledger has committed the ER (receipt issued) | **No transaction for that epoch commits after that point**, including requests already in progress (G-T1) | Rule 1 + the trust fence, durable (§9.5) |
| **G-R2** | The ER is stored by **≥ 3** peers (3 acks); no peer is Byzantine | No transaction commits more than Δ_read = 2 s after the third store, **even if every push to the ledger was suppressed** (G-T2) | Write set 3 + read set 3 > 5, so they overlap in ≥ 1 peer, which reports it (rule 4); statements ≤ 2 s old at commit |
| **G-R3** | The ER is stored by **≥ 4** peers (4 acks); at most 1 peer is Byzantine | As G-R2, with ≥ 1 **honest** reporting peer in every read | 4 + 3 − 5 = 2 peers in common; at most 1 lies |
| — | None of the above yet | **Eventual only.** The ledger may still accept until the ER reaches it or enough peers | Stated, not hidden |

**Your race scenario:** two peers sign a revocation; it hasn't reached the others; the ledger queries two stale peers.
- Revision 1 required only 2 statements, so this could pass.
- **Now:**
  - The two signing peers each push the ER **directly to the ledger** at once (G-R1 usually holds within milliseconds).
  - Even if those pushes are lost, the ledger needs **3** LIVE statements. While only 2 peers hold the ER, a query of the other 3 can still return LIVE. That is exactly the `PENDING` state, and the system reports it as pending, not as effective.
  - Anti-entropy carries the ER to the other peers within about 5 s of connectivity. At 3 holders G-R2 applies; at 4, G-R3.
- **What is no longer possible:** a revocation shown to the revoker as `COMMITTED` or `EFFECTIVE AT LEDGER` while the ledger still accepts the epoch.

#### 9.3.5 Failure behaviour

- **Peers unreachable.** Fewer than 3 valid statements means rejection (fail closed). This is the same availability condition as authorization itself (3 of 5), so revocation checking adds no new single point of failure.
- **Network partition:**
  - A ledger with fewer than 3 reachable peers accepts no recovery credentials at all.
  - A revocation issued on a side that can reach neither the ledger nor 3 peers stays `PENDING`. The ledger, on the majority side, may accept the epoch until the partition heals.
  - This is the **known limitation**, bounded by epoch expiry (≤ 10 min).
  - On heal, pushes and anti-entropy deliver the ER.
- **Byzantine peer:**
  - It can delay or withhold *its own* copy, or answer LIVE falsely. G-R3 bounds this.
  - It cannot forge an ER (it needs a second peer or an operator) or suppress other peers' pushes.
- **Compromised coordinator:**
  - It can refuse to relay. The ER still reaches the ledger through peers that receive it by gossip.
  - It cannot fabricate a LIVE status (nonce-bound peer signatures).
- **Clock skew** beyond 30 s makes that peer's statements invalid. That's fail closed, if enough peers are skewed.
- **Equivocation proofs** use the same push, acknowledgement and read path, with the same guarantees.
- **Issuer-compromise statements** use the same push, acknowledgement and anti-entropy path, but **not** the read path. Their guarantee is G-R1/G-T1 from the ledger receipt (§9.2).

### 9.4 Recovery credentials (fixes N2)

- **Issuance requires all of:**
  - mTLS identity `payment-api`, mapped to role PaymentService
  - evidence `{image_digest, config_hash}` matching the **EA-provenanced, peer-witnessed** capsule
  - OPA `workload.rego` allow
  - permissions ⊆ the role ∩ the capsule
  - a usable epoch
  - the issuer not distrusted
- **The token** carries:
  - `iss`, `sub`, `aud = ledger-service`, `epoch_id`, `authorization_hash`
  - `capsule_hash`, `permissions`, `jti`
  - `nbf`, `iat`, `exp` (≤ 120 s and ≤ epoch expiry)
  - **`cnf: {"x5t#S256": <thumbprint of payment-api's client certificate>}`**
- **The ledger rejects** a token presented over a TLS connection whose client certificate doesn't match `cnf`. A stolen token is useless without the workload's private key.
- **Recovery credentials stop working** on:
  - epoch expiry
  - revocation
  - replacement: the ledger accepts only the authorization the peers report as live
  - scope change: the permission intersection is recomputed per request

**Attestation honesty.** "Evidence" here means an authenticated workload identity plus a **claimed** image and config digest that must equal an approved capsule. It is **not** hardware attestation. A process holding payment-api's key could lie about its digest. Section 10 explains what the prototype can prove.

### 9.5 Transaction authorization, commit point and revocation ordering (final requirement 1)

This section fixes the race between a transaction already in progress and a revocation arriving at the same moment. A revocation is never retroactive. From the moment it becomes **effective**, **no** transaction under the revoked epoch or distrusted issuer commits.

#### 9.5.1 Definitions

- **Authorized.** A transaction is authorized **only** when every check passes **inside the ledger's commit critical section** (step 4 below).
  - A check that passed earlier does not count, whether in payment-api, in the coordinator or in the ledger's own pre-checks.
- **Committed.** The transaction row is durable in the ledger store, and the row has a ledger sequence number `txn_seq`.
  - Docker: PostgreSQL `COMMIT` with `synchronous_commit = on`.
  - Local: WAL append and `fsync`.
  - The ledger sends `201` **after** the commit, never before. Nothing else counts as committed: not a log line, and not a response from payment-api to its own caller.
- **Effective point of a revocation, `E`** (applies to an epoch revocation (ER), an equivocation proof or an issuer-distrust statement):
  - **`E_L`, effective at the ledger:** the instant the ledger commits the statement to its trust store, under the exclusive trust fence (§9.5.2). The receipt is signed after this point.
  - **`E_P`, effective through peers** (only for ERs and equivocation proofs, which the ledger also reads from peers): the instant the statement is durably stored by the 3rd peer (or the 4th, for the Byzantine-tolerant case), **plus Δ_read = 2 s**.
  - `E` is whichever of `E_L` and `E_P` comes first.
  - Issuer distrust has only `E_L`, because normal tokens are not checked against peers (§9.2).

#### 9.5.2 Ledger processing order

**Every request carrying a credential:**

1. **Pre-checks (no lock):**
   - mTLS identity
   - token signature, `cnf` binding and scope
   - authorization bundle: 3 vote signatures, declaration, approval and roles from the directory. The bundle is fetched from the coordinator once per epoch, verified, then cached; it is immutable.
   - `Idempotency-Key` lookup
2. **Status read (no lock; recovery credentials only).** Get 3 nonce-bound statements (§9.3.3). For each nonce, the ledger records the **monotonic** time at which it generated it.
3. **Enter the trust fence in shared mode.**
4. **Inside the fence, re-check everything that can change:**
   - the local trust store: ERs, equivocation proofs, issuer distrust, manifest version and quarantine. This includes anything stored during step 2.
   - every one of the 3 nonces was generated **≤ Δ_read (2 s)** before now, on the ledger's monotonic clock. If not, leave the fence and redo step 2. After 2 retries, return `503`.
   - the token's `exp`/`nbf` (±30 s token skew) and the epoch's `expires_at`, against the ledger's clock
   - the `Idempotency-Key` is not already committed
5. **Commit the transaction row** (one database transaction). Then leave the fence and respond `201 {txn_seq}`.

**Every trust-state write** (an ER, equivocation proof, issuer distrust, or manifest or quarantine change) takes the fence in **exclusive** mode, in this order:
1. Wait for in-progress commits to finish.
2. `fsync` the statement to the ledger trust WAL.
3. Increment `trust_seq`.
4. Read `fence_txn_seq`, the highest `txn_seq` committed so far.
5. Leave the fence.
6. Sign `REVOCATION_RECEIPT {revocation_hash, epoch_id, received_at, trust_seq, fence_txn_seq}`.

#### 9.5.3 Guarantees

| ID | Guarantee | Why it holds |
|---|---|---|
| **G-T1** (ledger path, strict) | No transaction under a revoked epoch or distrusted issuer commits after `E_L`. Every committed transaction under it has `txn_seq ≤ fence_txn_seq` from the receipt | Commits (shared mode) and trust writes (exclusive mode) are serialized. Any commit after the write re-reads the trust store inside the fence and is rejected |
| **G-T2** (peer path, under the conditions of G-R2/G-R3) | No transaction under a revoked epoch commits after `E_P`, even if every push to the ledger was suppressed | A commit at time *c* > `E_P` needs all 3 nonces generated after *c* − 2 s, which is after the ER was stored on ≥3 peers (≥4 for one Byzantine peer). So every status query was sent after that storage. Quorum intersection puts an (honest) holder among the 3, and its statement carries the ER, so the transaction is rejected and the ER stored. This uses only the ledger's monotonic clock and real-time ordering; peer clocks don't matter |
| **G-T3** (no partial effect) | A request in flight at `E` is rejected in step 4 with `403 epoch revoked` or `403 issuer distrusted`, and none of its effects are applied | One database transaction per request, committed only in step 5 |
| **G-T4** (unknown outcome) | A client that times out can retry with the same `Idempotency-Key`. If the request had committed, it gets the **original** result; otherwise the request is evaluated from scratch, so a revocation in between causes a rejection | The idempotency record is part of the transaction row |
| **G-T5** (crash) | G-T1 survives a ledger crash at any point | The statement is fsynced before the receipt. The trust store loads before the listener opens. Postgres and WAL commits are durable |

**What is not claimed:**
- Revocation does not undo transactions committed before `E`. The receipt's `fence_txn_seq` identifies them exactly; that is the audit answer to "what happened before revocation".
- Between issue and `E`, the revocation is not effective. The revoker's console says `PENDING` (§9.3.2) and never claims more.
- The design assumes **one ledger instance** (threat model T8). Replicated ledgers would need the fence inside the shared database (a row lock on a trust row); that is out of scope.

**Cost.** Commits share the fence with each other, so they don't slow each other down. They wait only for the few milliseconds of a trust write. Status reads happen outside the fence, so a revocation never waits for a 500 ms peer timeout.

#### 9.5.4 Adversarial tests (required, §17)

Ledger failpoints are compiled in only with build tag `failpoints`. The release CI checks that no release binary contains them.

| Test | Scenario | Pass condition |
|---|---|---|
| `TestFence_InFlight` | 500 concurrent transactions, each paused at a random failpoint: after pre-checks, after the status read, or inside the fence before commit. An ER is pushed at a random moment. 50 random seeds, under `-race` | Every `201` has `txn_seq ≤ fence_txn_seq`. Every request that reaches step 4 after the receipt gets `403`. The store holds no row for the epoch above `fence_txn_seq` |
| `TestFence_PeerPath` | The ledger's inbound pushes are blocked. The ER is stored on 3 peers at time *t*. Transactions whose nonces were generated before *t* are held until after *t* + 2 s | Zero commits after *t* + 2 s. The held transactions are refreshed and rejected |
| `TestFence_PeerPathByzantine` | 4 holders; one queried peer lies (answers LIVE) | As above |
| `TestFence_IssuerDistrust` | Concurrent normal-token transactions while `ISSUER_COMPROMISE` is stored | Same as `TestFence_InFlight` for the `kid` |
| `TestIdempotency_AcrossRevocation` | Commit; the ledger crashes before responding; the epoch is revoked; the client retries with the same key, then with a new key | Same key → the original `201`. New key → `403` |
| `TestFence_CrashBetweenFsyncAndReceipt` | `kill -9` the ledger after the ER fsync, before the receipt is signed | After restart, the ER is enforced. The coordinator's retry gets a receipt with the same `trust_seq` |
| System `revocation_race` | Real processes. `reclaim relay` adds 0–800 ms delays. The scenario driver runs 200 transactions while revoking | Same assertions, using the ledger's own transaction list and the receipt |

---

## 10. Trust Capsule lifecycle

1. **Build provenance.** `reclaim ea capsule create` computes the digests itself, at build time:
   - Docker: from `docker image inspect` (repo digest of `payment-api`)
   - Local: from the SHA-256 of the binary and the config file

   It then writes a capsule proposal.
2. **Approval.** The EA signs `CAPSULE_PROVENANCE {capsule_hash, image_digest, config_hash, source_commit, built_at, valid_until}`. A capsule has a validity period (default 30 days).
3. **Witnessing.** Peers witness only a capsule that:
   - carries a valid EA provenance signature
   - is unexpired and not revoked
   - passes `ValidateCapsulePolicy`
   - matches the hash the peer computes itself

   Peers persist witnessed capsules.
4. **Trusted status** needs ≥ 3 witness signatures from ACTIVE, non-quarantined WITNESS peers. It is recomputed on every membership or quarantine change (as today) and on capsule expiry.
5. **Revocation and replacement:**
   - `reclaim ea capsule revoke`, or a new version with a higher `version` and a `previous_capsule_hash` link.
   - An authorization may reference only the currently trusted version.
6. **What this proves** (to be stated in the security documents):
   - that the digests a workload *reports* equal the digests an EA holder approved and three peers witnessed
   - **it does not prove** the running process actually has that digest, nor that the approved artifact is safe

   A matching hash is not safety.

---

## 11. Audit integrity

- **Canonical encoding.**
  - Events are encoded with a strict canonical JSON encoder: sorted keys, no floats (integers are int64 or strings), UTF-8 NFC, no HTML escaping.
  - A payload type that can't be encoded canonically is a programming error, caught by tests.
  - The hash is `SHA-256("reclaim/v2/audit-event\n" || canonical(event without hash/signature))`.
- **Domain-separated signatures:** `Sign(audit_key, "reclaim/v2/audit-sig\n" || hash)`.
- **Persistence:** the chain is appended to the coordinator's WAL, with an fsync before an event counts as written.
- **Checkpoints:**
  - Every 25 events or 10 s, the coordinator publishes `CHECKPOINT {seq, head_hash, prev_checkpoint_hash}`.
  - Each peer verifies that the checkpoint extends its previously stored checkpoint (it fetches the event segment over mTLS and recomputes it), then countersigns `CHECKPOINT_SIG` and **stores it durably**.
  - A checkpoint is *anchored* when 3 peers have countersigned it.
- **Verification (VALID / INVALID / UNVERIFIED):**
  - **INVALID:** any hash, signature, sequence or linkage error, or the chain fails to reach the latest anchored checkpoint (deletion, truncation or rewrite).
  - **UNVERIFIED:** no anchored checkpoint could be obtained (peers unreachable), or events exist after the latest anchor that aren't covered yet.
  - **VALID:** linkage, signatures and every peer-held anchored checkpoint verify.
  - `reclaim audit verify <export.json> --peers …` runs the same check outside the coordinator.
- **Flooding:**
  - Peer messages arrive only over mTLS from registered peers, so anonymous messages are impossible.
  - Per-source token buckets apply.
  - Repeated rejections are **aggregated** into one `REJECTIONS_SUMMARY` event per source per minute (with counts).
  - The audit chain has a hard ceiling: beyond 100,000 events, snapshot and rotate.
- **Remaining limitation (documented).**
  - The coordinator can still *withhold* new events or delay checkpoints, but it cannot rewrite or truncate anchored history.
  - Events after the last anchor (≤ 25 events or ≤ 10 s) are protected by the coordinator's signature only.
  - A hash chain is tamper-*evident* relative to anchors, not immutable.

---

## 12. Persistent state

### 12.1 Store design (standard library only)

- Each component owns `state/<component>/`, containing `snapshot.json` and `wal.log`.
- **Record format:** `len(uint32) | sha256(record) | canonical JSON record`.
- **Commit:** append, then fsync the file, then acknowledge. Effects such as signing a vote or answering a client happen **after** the commit.
- **Compaction:**
  1. write `snapshot.tmp`
  2. fsync it
  3. rename it to `snapshot.json`
  4. fsync the directory (best effort on Windows)
  5. truncate the WAL
- **Recovery on open:**
  1. load the snapshot (verify its checksum)
  2. replay WAL records
  3. **torn tail** (incomplete last record): truncate to the last good record, log `STATE_TAIL_TRUNCATED`, continue
  4. **corruption before the tail** (checksum mismatch): **refuse to start**, report `STATE_CORRUPTED`, and require operator intervention
- **Concurrency:** one writer per component (an OS file lock on `state/<component>/LOCK`), so two copies of a peer can't share state.
- **Why not SQLite or bbolt:** this avoids new dependencies and CGO (your 8 GB Windows laptop, no GCC). The data is small. If you prefer, bbolt (pure Go) is a drop-in alternative.

### 12.2 What each component persists

| Component | Persisted | Authority |
|---|---|---|
| Peer | Vote records (epoch → authorization hash, expiry); live-authorization registry; witnessed capsules + provenance; manifest, directory and trust-config versions (anti-rollback); per-sender gossip high-water marks; **epoch-revocation set** (ERs, own acks, own revocation votes), equivocation proofs, issuer-distrust statements; countersigned checkpoints | **Peer-local; never taken from the coordinator** |
| Coordinator | Incidents, declarations, approvals, epochs and authorizations, collected votes, audit chain, published checkpoints | Orchestration record only |
| Ledger | Trust WAL: issuer-distrust statements, **ERs and the receipts it issued** (with `trust_seq` and `fence_txn_seq`), equivocation proofs, manifest version. Verified authorization bundles; seen-`jti` cache (diagnostics). Transactions with `txn_seq` and their `Idempotency-Key` results (Postgres in Docker, WAL file in local mode) | Ledger-local |
| Coordinator (revocation tracking) | ERs relayed, acks and receipts collected per ER (for the revoker's status display only) | Informational; not used by the ledger |
| Gateway | Session key, login-throttle state (sessions are in memory; a restart logs everyone out) | Gateway-local |

### 12.3 Restart behaviour

- **Peer restart during voting.** The peer reloads its vote records and refuses any different authorization for an epoch it already signed. If it had signed, the vote is re-sent identically.
  - Before the WAL commit there was no signature; after the commit, the signature is reproducible.
  - Ed25519 is deterministic, so re-signing gives the same bytes.
- **Coordinator restart during voting.** Epochs, collected votes and the audit chain reload, and voting continues. Peers' own records prevent anything inconsistent.
- **Coordinator restart while ACTIVE.** The issuer private key is deliberately *not* persisted (§12.4). The epoch moves to `ISSUER_LOST`: no new credentials, existing tokens run to their ≤120 s expiry, and a new recovery needs a new declaration, approval and quorum.
- **Ledger restart.** Issuer distrust, ERs and receipts reload before the listener opens; then every request needs 3 fresh peer statements, as always. A receipt the ledger issued before a crash stays honoured (G-R1/G-T5), because the ER is fsynced before the receipt is signed. Idempotency results reload with the transactions.

### 12.4 Why the issuer key is not persisted

- Persisting it would let anyone who copies the coordinator's disk mint credentials for the rest of the epoch.
- Losing it after a crash costs availability (one re-authorization), not safety.
- Threshold issuance (for example FROST) would remove the coordinator's sole custody of this key. It stays **out of scope** for this phase, and the documents keep saying so.

---

## 13. Policy enforcement (OPA)

- **One signed policy bundle** (`policy/*.rego` plus data), with its hash pinned in the EA-signed trust config. A service refuses to start if the bundle hash differs.

| Policy | Evaluated by | Decides |
|---|---|---|
| `operator.rego` (new) | gateway, coordinator **and** payment-api (for `payment:test`) | Human RBAC, the R1/R2 checks and route → permission mapping |
| `recovery.rego` (rewritten) | **every peer** before signing, and the coordinator | Declaration/approval validity, separation of duties, threshold, lifetime, scope ⊆ capsule |
| `peer.rego` (rewritten) | coordinator **and** ledger when counting votes | Eligibility: ACTIVE, SIGNER, not quarantined or revoked, fresh, valid signature, epoch context |
| `workload.rego` (extended) | coordinator (issuance) **and** ledger (every request) | Workload role → permissions, capsule match, scope |

- **Engine:** the OPA Go library (`github.com/open-policy-agent/opa/v1/rego`), compiled into each enforcing service and run over the **same** bundle in both profiles. It is pure Go and needs no CGO.
- **Failure handling:** if evaluation errors, times out (≤ 200 ms) or returns undefined, the result is **deny**. There is no fallback path, and a test proves it by corrupting the bundle.
- **Locking:** policy evaluation is pure in-process computation with no network call, so the issue-11 lock problem disappears. Code still evaluates outside long-held locks where possible.
- **Rego tests:**
  - `policy/*_test.rego`, positive and negative, run from `go test` through OPA's tester package.
  - The same tests run in CI with the `opa test` CLI.
- **Deviation from today:** the separate `opa` container goes. Section 19 explains why this is not an "embedded bypass".

---

## 14. Deployment profiles: Docker and local

Both profiles run the **same** nine service processes plus the gateway, with the **same** generated keys, mTLS, policies and state layout.

| Aspect | Docker Compose (default demo) | Local (no Docker) |
|---|---|---|
| Init | `reclaim init` (container `reclaim-init` or host) → `deploy/secrets`, `deploy/public` | `reclaim init` on the host → same layout |
| Processes | One container per service | One OS process per service (`scripts/start-local.ps1`, `scripts/start-local.sh`) |
| Secrets | Compose `secrets:` per service: each container receives **only its own** key files under `/run/secrets` | Each process is started with paths to **only its own** `deploy/secrets/<svc>` directory |
| Transport | mTLS on every service port; no plaintext listener | Identical (loopback) |
| Networks | `mesh` (peers, coordinator, ledger), `business` (iam, payment, ledger, db, coordinator for credential requests), `edge` (gateway, coordinator, payment-api: exactly the two services the gateway calls). Only the gateway publishes a host port (`127.0.0.1:8443`). Peers are not on `business` or `edge` | Loopback; per-peer addresses 127.0.0.11–15 so the fault relay (§15) can cut links |
| State | Named volume per service | `deploy/state/<svc>` |
| Ledger store | PostgreSQL | WAL store (the same transaction semantics, without Postgres) |
| OPA | Library in each service | Identical |
| Console | `https://127.0.0.1:8443` via the gateway | Identical (the Vite dev server proxies to the gateway) |
| Health | `healthcheck` on every service (mTLS client in the binary: `phoenix healthcheck`) | `scripts/status` |
| Memory target | ≈ 10 × 30–60 MB + Postgres | ≈ 10 × 30–60 MB; fits 8 GB |

- **Lab mode** is off unless the operator starts with `--lab`.
- **Toolchain:** one Go version everywhere: the `go`/`toolchain` lines in `go.mod`, the Dockerfile builder image (pinned by digest; today it is `golang:1.27.1`, which disagrees with `go.mod`), CI and release builds. S1 pins it to 1.26.6, per decision 4.
- **The legacy Next.js dashboard** is not built or started in either profile (§21.3 D-6).
- **No fallback.** If any key, certificate, manifest or policy bundle is missing or invalid, the service exits with an error.
- `PHOENIX_TLS_MODE=off` and `PHOENIX_DEMO` are **removed**.
- In-process unit tests use fixtures and never touch these paths.

---

## 15. Real failure demonstrations

The tool is `reclaim fault …` (host-side CLI), with two backends:

| Scenario | Docker backend | Local backend | What the system should show |
|---|---|---|---|
| Peer crash | `docker kill peer-3` | Kill the process (`taskkill /PID` on Windows, `SIGKILL` elsewhere) | Peer unreachable → not eligible; quorum continues with 4 |
| Peer restart | `docker start peer-3` | Relaunch the process | Reloads durable state; refuses conflicting votes; becomes eligible after a fresh challenge |
| Network partition {4,5} vs rest | `docker network disconnect mesh peer-4 peer-5` | Fault relay (below) drops every connection to and from peers 4 and 5 | Majority side authorizes; minority can't; gossip resumes on heal |
| Coordinator crash or restart | `docker restart coordinator` | Kill and relaunch | Epochs reload; an ACTIVE epoch becomes `ISSUER_LOST`; voting resumes |
| Two peers down | Kill peers 4 and 5 | Same | 3 left: still authorizes (all three must sign) |
| Three peers down | Kill 3, 4 and 5 | Same | SAFE MODE; nothing can be authorized |
| IAM key theft | `reclaim fault steal-iam-key` copies normal-iam's key into an attacker tool that mints tokens | Same | Ledger accepts until `ISSUER_COMPROMISE`, then rejects all, including after epoch expiry |
| Byzantine peer | `reclaim fault byzantine peer-2`: restarts peer-2 with a lab build that double-votes | Same | `EQUIVOCATION_PROOF`; both epochs revoked; peer-2 quarantined |
| Simulated (labelled) | Existing in-process flags (including payment-api's digest-tamper flag), behind `RECLAIM_LAB_MODE=true` and `simulation:run` | Same | Marked SIMULATED in the audit chain and the UI. Flags change inputs only (§21.1) |

- **Local network partitions without admin rights.** Every service listens on loopback, and peers and the coordinator reach each other only through **`reclaim relay`**, a small TCP forwarding process per peer link.
  - Cutting a relay closes and refuses real TCP connections. From the services' point of view this is a genuine network failure.
  - It needs no firewall changes or admin rights, so it works on your Windows laptop.
  - True kernel-level isolation (network namespaces) is Linux-only, and Docker provides it.
- **The UI never triggers real faults.** The gateway has no Docker socket and no process control. Faults are run from the host terminal; the UI shows their observed effects.

---

## 16. API and protocol changes

### 16.1 Gateway (browser-facing, HTTPS, session and CSRF)

Permissions are pre-checked here and **re-resolved by the coordinator from the EA directory** (R6). **Tier 2** routes also need an operator signature made in `reclaim sign`.

| Method & path | Permission | Tier | Notes |
|---|---|---|---|
| `POST /auth/login`, `POST /auth/logout` | — | — | Throttled |
| `GET /auth/session` | authenticated | 1 | Operator, roles and permissions (display only) |
| `GET /api/v2/state`, `/incidents`, `/epochs/{id}`, `/peers`, `/capsule` | `*:view` | 1 | |
| `POST /api/v2/sign-requests` | depends on the action | 1 | Body `{action, parameters}`. Returns the canonical signing request (`domain`, `payload`, `payload_hash`, `short_code`, text block). **Prepares only; changes no state** |
| `POST /api/v2/incidents` | `incident:declare`; **plus** `recovery:initiate` if the declaration requests recovery (it carries a capsule and scope) | 2 | Body `{signing_request_hash, signature_block}`. Only a recovery-requesting declaration can be approved |
| `POST /api/v2/incidents/{id}/approve` | `recovery:approve`, R1 | 2 | Same body |
| `POST /api/v2/incidents/{id}/reject` | `recovery:approve` | 2 | Same body |
| `POST /api/v2/epochs/{id}/revoke` | `recovery:revoke` | 2 | Returns the revocation's live status (`PENDING`, …) |
| `GET /api/v2/revocations/{hash}` | `incident:view` | 1 | Acks and receipts so far (§9.3.2) |
| `POST /api/v2/issuers/{kid}/compromise` | `issuer:declare-compromise` | 2 | |
| `GET /api/v2/audit`, `GET /api/v2/audit/checkpoints`, `GET /api/v2/audit/export` | `audit:read` | 1 | Export is the input to the offline `reclaim audit verify` |
| `POST /api/v2/payment-test` | `payment:test` | 1 | Body `{amount}`. The gateway calls payment-api `POST /v2/pay` over mTLS. payment-api performs **one real** ledger transaction with whatever credential it legitimately holds, and the ledger's actual response (`txn_seq`, or the refusal reason) is returned unchanged. It changes no trust state; it is a business action, audited at the ledger |
| `POST /api/v2/audit/verify` | `audit:verify` | 1 | Returns VALID / INVALID / UNVERIFIED with reasons |
| `GET /api/v2/events` | `audit:read` | 1 | SSE, as today |
| `POST /api/v2/lab/{scenario}` | `simulation:run`, lab mode only | 1 | Results marked simulated |

### 16.2 Coordinator (mTLS only)

| Caller identity | Routes |
|---|---|
| `gateway` | All `/v2/...` operator routes, with a session assertion (§6.4; **no roles**). The coordinator resolves roles from its own directory copy |
| `peer-N` | `/v2/peer/heartbeat`, `/v2/peer/vote` (asynchronous vote delivery), `/v2/audit/segment` (for checkpoints) |
| `payment-api` | `POST /v2/credentials` |
| `ledger-service` | `GET /v2/epochs/live/bundle` (authorization + declaration + approval + 3 votes) |
| `monitor` | `GET /metrics` |

**Removed:** `/api/actions/*` (moved to `/v2/lab/*`, lab mode only), `POST /api/autonomy/toggle`, and unauthenticated `/internal/peer-message`.

**Automatic recovery:**
- Automatic declaration of an incident is **removed**, because it conflicts with the two-person rule.
- Automatic vote *collection* after approval remains.
- The UI explains this.

### 16.3 Peer (mTLS only)

| Caller | Route |
|---|---|
| coordinator | `POST /v2/proposal` (authorization + declaration + approval), `POST /v2/witness` (capsule + provenance), `POST /v2/challenge`, `POST /v2/checkpoint`, `POST /v2/revocations` (push an ER; returns a signed ack) |
| ledger-service | `POST /v2/status` with body `{epoch_id, authorization_hash, nonce}`, returning a nonce-bound signed statement (§9.3.3) |
| lab only | `POST /v2/lab/*` |

`/admin/offline` and `/admin/online` are removed. Real faults replace them; in lab mode, flags are available through `/v2/lab`.

### 16.4 Ledger (mTLS only)

| Caller | Route |
|---|---|
| payment-api, reporting-api | `POST /v2/transactions` (requires an `Idempotency-Key` header; result `201 {txn_seq}`), `GET /v2/transactions` (`ledger:read`), `GET /v2/transactions/by-key/{key}` (outcome of an earlier attempt, §9.5.3 G-T4) |
| coordinator, peer-1…5 | `POST /v2/trust/issuer-compromise` (signed statement verified) |
| coordinator, peer-1…5 | `POST /v2/revocations`: push an ER or equivocation proof; returns a signed `REVOCATION_RECEIPT {revocation_hash, epoch_id, received_at, trust_seq, fence_txn_seq}` |

**payment-api** (mTLS): adds `POST /v2/pay` for caller identity `gateway` only. payment-api checks the gateway's session assertion exactly as the coordinator does (§6.4 checks 1–5), resolving `payment:test` from **its own** verified directory copy (R6). It moves today's `/api/pay` behind mTLS and removes the fixed amount. `/admin/tamper` and `/admin/reset` move to `/v2/lab/*` (lab mode only).

### 16.5 Signature domains (complete list)

```
reclaim/v2/ea/membership
reclaim/v2/ea/operators
reclaim/v2/ea/trust-config
reclaim/v2/ea/capsule-provenance
reclaim/v2/operator/declaration
reclaim/v2/operator/approval
reclaim/v2/operator/rejection
reclaim/v2/operator/epoch-revocation
reclaim/v2/operator/issuer-compromise
reclaim/v2/gateway/assertion
reclaim/v2/peer/capsule-witness
reclaim/v2/peer/epoch-vote
reclaim/v2/peer/epoch-revocation-vote
reclaim/v2/peer/revocation-ack
reclaim/v2/peer/status
reclaim/v2/ledger/revocation-receipt
reclaim/v2/peer/checkpoint
reclaim/v2/peer/challenge
reclaim/v2/gossip/<type>
reclaim/v2/audit-event
reclaim/v2/audit-sig
```

- Every signature is made over `domain || "\n" || SHA-256(canonical body)`.
- Membership (`ea/membership`) and epoch revocation (`operator/epoch-revocation`, `peer/epoch-revocation-vote`) are in **different domains** by design (§8.4).
- A unit test checks every pair of domains against each other for cross-acceptance.

### 16.6 Compatibility

- The v1 routes are removed in the same phase that adds their v2 replacements.
- The console is updated in the same phase.
- There's no period in which both sets run, because v1's anonymous routes are themselves the vulnerability.

---

## 17. Test strategy

| Layer | Location | Runs where | Examples (all from Part 14 plus the findings) |
|---|---|---|---|
| Unit | `*_test.go` | `go test ./...` | Canonical encoder; every signature-domain pair; state machine (every illegal edge; no direct `Status` writes); WAL torn tail and corruption; JWT skew ±30 s; `cnf` mismatch |
| Policy | `policy/*_test.rego` | `go test` (OPA tester) + `opa test` | Auditor cannot approve; operator cannot self-approve; admin has no approve; ReadOnlyService cannot write; PaymentService cannot reach admin routes; unknown route denied; corrupted bundle denied |
| Component (adversarial) | `phoenix/*/adversarial_test.go` | `go test` | 2 votes fail, 3 succeed; duplicate, invalid, quarantined, stale and wrong-epoch votes fail; witness signature reused as a vote fails; unapproved capsule, wrong digest, bad signature and revoked capsule fail; an IAM token with a distrusted `kid` fails before, during and after an epoch; older-epoch token fails; flood is summarized and bounded |
| **System, multi-process** | `tests/system/` (build tag `system`) | `go test -tags system ./tests/system` on Linux and Windows | Builds the binary, runs `reclaim init` in a temp dir, starts 10 **real processes** with relays, drives the gateway with real HTTPS logins |
| **System, multi-container** | `tests/compose/` + `.github/workflows/compose.yml` | Docker host or CI | The same scenario driver against Compose, with the Docker fault backend |
| Frontend | `frontend/tests/` | Vitest (units) + Playwright (end to end against the system profile) | Login, session expiry, unauthorized states, approval signing, VALID/INVALID/UNVERIFIED display, unavailable states, responsive; the integration contract tests of §22.3 (action contract, failure injection, fixture canary, lab labelling) |
| **Ledger concurrency** | `apps/ledger/fence_test.go` (tag `failpoints`) | `go test -race -tags failpoints` | The tests listed in §9.5.4 |
| **Release** | `.github/workflows/release.yml` | CI + the maintainer's machine | Reproducible-hash comparison, `SHA256SUMS` signature verification, and no failpoint, lab or fixture code in release binaries (§6.6) |

**System scenarios** (run on both process and container backends):
- quorum success, and quorum failure at 2/3
- the full two-person flow, including self-approval refused
- peer crash and restart in the middle of voting, with no conflicting vote
- coordinator restart in VOTING and in ACTIVE (`ISSUER_LOST`)
- partition {4,5}: majority authorizes, minority cannot, heal
- conflicting proposals with one Byzantine peer, resulting in an equivocation proof and both epochs revoked
- IAM key theft followed by issuer compromise
- revocation hidden by the coordinator, still detected through peer status
- **revocation race:** an ER held by 2 peers only, with the ledger's pushes blocked, shows `PENDING` and the ledger may accept. At 3 holders the ledger rejects on every one of 100 randomized queries; at 4 holders with one lying peer, it also rejects on every query.
- **in-flight transactions vs revocation (§9.5.4, `revocation_race`):** no transaction commits after the effective point; every committed one has `txn_seq ≤ fence_txn_seq`
- idempotent retry across a revocation and a ledger crash
- stale or replayed status statement (wrong nonce, old membership version, skewed clock) rejected
- a single peer claiming `REVOKED` without evidence can't revoke
- ledger receipt honoured across a ledger restart
- gateway assertion with injected roles: ignored, logged, and the operator's real permissions still apply
- signature made for one action replayed for another: rejected (domain and payload hash)
- `reclaim sign`: refuses unknown domains, expired requests, over-long lifetimes, self-approval and non-interactive confirmation
- audit truncation and rewrite resulting in INVALID; peers down resulting in UNVERIFIED
- forged keys from the old public labels rejected everywhere
- anonymous requests rejected on every port

**Acceptance.** `ACCEPTANCE_CHECKLIST.md` lists every item that must pass before the work is called complete, with the evidence each item needs, and the end-to-end scenario from a clean install. A phase is finished only when its checklist items pass.

**Honesty rule.**
- The test report lists exactly what ran, where, and with which toolchain.
- **Results from stand-in libraries are never reported as evidence that the real application builds or works.** Real-build evidence requires Go 1.26.6 with the real modules (decision 4).
- The Compose suite is marked "not run" unless it actually ran on a Docker host or in CI.

---

## 18. Migration plan and phases

Each phase is a small set of commits on `security-architecture-hardening` (branched from `live`; `live` and `frontend` are untouched; no force-push). Each phase ends with tests, a written report and your review.

| Phase | Content | Closes |
|---|---|---|
| **S0** Prerequisites | Create the branch; commit the currently untracked docs; replace committed demo seeds with "removed" notes; secret-scanning CI step | N8 |
| **S1** Keys and transport | `reclaim init` / `reclaim ea`; EA-signed manifest and trust config; remove `DeterministicKey` and TLS-off from runtime; mTLS everywhere; per-service secrets in Compose and local launchers | N1, D1–D3, Critical findings |
| **S2** Durable state | WAL store; peer vote and witness persistence; coordinator epoch and audit persistence; restart tests | D7, Part 9 restart items |
| **S3** Gateway and RBAC | Gateway mode, login, sessions, CSRF; signed operator directory; OPA library + `operator.rego`; coordinator assertion checks; rate limits; audit flood summarizing; remove anonymous routes | N5, issue 9 |
| **S4** Two-person approval and peer validation | `reclaim sign` (init, sign, rotate) and EA enrolment of operator keys; reproducible build and `SHA256SUMS` signing procedure (§6.6); canonical signing requests; signed declaration, approval and rejection; coordinator role resolution from the directory (R6); peers verify both with `recovery.rego`; capsule provenance and approval; incident-type model | D6, Part 7/8, correction A |
| **S5** Peer cross-check and revocation | Gossip of proposals and votes, conflict detection, equivocation proofs; epoch-revocation statements (3 sources), acks, anti-entropy; ledger push with receipts; nonce-bound status, read quorum of 3; **ledger trust fence, commit point, idempotency keys and failpoint race tests (§9.5)** | D4, D5, N4, correction B, issue 10 (mesh links from mutually signed gossip only) |
| **S6** Credentials and issuer compromise | `ISSUER_COMPROMISE`; ledger trust state; certificate-bound tokens; workload roles; JWT skew | Issue 7, N2, issue 14 |
| **S7** Audit integrity | Canonical encoder; domain-separated audit signatures; checkpoints countersigned by peers; VALID/INVALID/UNVERIFIED; offline verifier | N3, issue 12 |
| **S8** State machine and trust fixes | Route every transition through `Transition`; `ISSUER_LOST`; UNVERIFIED → `SUSPECT` (not OFFLINE); reset can't lift quarantine | Issues 5, 6, 13, 15 |
| **S9** Real faults and system tests | `reclaim fault`, `reclaim relay`, `tests/system`, `tests/compose`, CI workflows (Compose and release); legacy dashboard removed from Compose and launchers | D9, D12 |
| **S10** Frontend functional integration | Remove the fixture modules (§21.3); typed API client; login, session, permission-aware UI, signing flows, revocation status, new states and errors; integration contract (§22) and its tests; simulated vs real labelling | Part 13, final requirements 5 and 6 |
| **S11** Visual redesign (separate track) | Design proposal → your approval → apply to the seven pages of §22.2 | Part 12 |
| **S12** Final acceptance | Run the full `ACCEPTANCE_CHECKLIST.md` and the end-to-end scenario in both profiles; write the report (what ran, where, with which toolchain; what didn't run) | Final requirements 3 and 7 |

**Why this order:**
- S1 first, because it alone closes the three demonstrated critical attacks: forged quorum, forged IAM tokens and anonymous credentials. It does that by removing public keys and anonymous access.
- S2 next, because later phases' safety rules (one live authorization, anti-rollback) depend on durable peer state.

**Existing functionality preserved:**
- every current page and workflow keeps working, behind login
- the eight simulation scenarios remain (lab mode), plus the real faults
- the audit view, the network view and the payment test all remain

---

## 19. Deviations from the current architecture, and why

| # | Deviation | Why | What is lost |
|---|---|---|---|
| V1 | The separate OPA container is replaced by the OPA library compiled into each enforcing service | Identical Rego in both profiles; no network hop under a lock; fewer moving parts on an 8 GB laptop; peers and the ledger evaluate independently instead of trusting one policy server | A separately inspectable OPA server. The bundle hash is pinned and reported in `/v2/state` instead |
| V2 | `PHOENIX_TLS_MODE=off`, `PHOENIX_DEMO` and the deterministic-key fallback are removed from runtime | They are the root cause of the critical findings | "Start with no setup": `reclaim init` becomes a required first step (one command) |
| V3 | A new gateway service; the browser no longer talks to the coordinator | Browsers can't do service mTLS; humans need sessions and RBAC | The direct coordinator URL for the console |
| V4 | Automatic incident *declaration* is removed | It contradicts the approved two-person rule | One-click auto-recovery; voting after approval stays automatic |
| V5 | Local mode uses a TCP relay for partitions | Real connection failures without admin rights on Windows | Kernel-level isolation in local mode (Docker provides it) |
| V6 | The issuer key isn't persisted; `ISSUER_LOST` after a coordinator restart | Disk theft must not yield a minting key | Continuity of an active epoch across a coordinator crash |
| V7 | `REVOKING` is removed; revocation becomes a signed, single-step fact | Revocation must be verifiable by the ledger, not a coordinator status | Nothing functional |
| V8 | `/admin/offline|online` and `kill-peer`/`restore-peer` move to lab mode; real faults use `reclaim fault` | You asked for real failures, with simulations labelled | Browser-triggered faults (now host-triggered) |
| V9 | Peer membership and quarantine lifting move to the offline EA | The coordinator must not control trust membership | Clearing quarantine from the UI |
| V10 | Operator signing in a separate `reclaim sign` utility (copy/paste, no listener) instead of the browser | Malicious JavaScript can *use* a non-extractable browser key; nothing can reach a utility that has no listener | 20–40 s per signed action; a local binary per operator; no mobile signing |
| V11 | Ledger needs 3 nonce-bound peer statements per request, plus a direct revocation push with receipts | Closes the stale-status race and gives a defined guarantee | One more peer query per request (3 vs 2); the ledger is unavailable when fewer than 3 peers are reachable, which is already the authorization condition |
| V12 | Ledger trust fence; transactions need an `Idempotency-Key`; status statements must be ≤ 2 s old at commit | Final requirement 1: no commit after a revocation is effective, and a defined outcome for retries | Clients must send an idempotency key; a slow status read is retried (≤ 2 times) |
| V13 | Signed, reproducible releases of `reclaim`/`phoenix` with an offline release key | Final requirement 2: operators must be able to verify the signer | A release step that needs the maintainer's offline key and a second build |
| V14 | Frontend fixture modules removed; legacy dashboard no longer deployed; payment test moved behind `payment:test` and mTLS | Final requirements 5 and 6 | Nothing functional: every page keeps its features, backed by real data |

---

## 20. Decisions and remaining blockers

**All design decisions are resolved.** Revision 3 adds no new decision points; it states mechanisms required by your final requirements.

| # | Decision | Resolution |
|---|---|---|
| 1 | Operator signing keys | **Separate local utility `reclaim sign`**: copy/paste, no listener, typed confirmation, passphrase-encrypted key. Browser keys and gateway-held keys are rejected (§6.5). Releases are signed and reproducible (§6.6) |
| 2 | Epoch revocation | **Operator signature, or equivocation proof, or 2-of-5 peers.** Never a single peer. Kept separate from peer membership revocation (§8.4, §9.3). Commits are fenced against revocation (§9.5) |
| 3 | Local partitions | **`reclaim relay`** (§15) |
| 4 | Build environment | **Real modules from `proxy.golang.org` / `sum.golang.org` with Go 1.26.6.** Stand-ins are never used as build evidence. Compose is reported "not executed" unless it ran on Docker or CI |

**Remaining blockers** (environmental, not design; none prevents S0):

| # | Blocker | Blocks | What resolves it |
|---|---|---|---|
| B1 | `proxy.golang.org` and `sum.golang.org` are not reachable from my workspace today | Every real build and test from **S1** onward | You add both domains in your Claude settings (Settings → Capabilities → allowed domains). I check once at the start of S1 and stop if they're still unreachable |
| B2 | No Docker in my workspace, and I don't push to GitHub | The Compose acceptance items (`[SC]` in the checklist) and the CI workflows | You run `tests/compose` on a Docker host, or push the branch yourself so that GitHub Actions runs it. Until then those items are reported **not executed** |
| B3 | I can't run Windows | The Windows local-profile items (`start-local.ps1`, ACLs, `taskkill` faults) | You run the Windows part of the end-to-end scenario; I supply the script and the expected output |
| B4 | The release signing key must be created and kept offline by you, and the reproducible-build comparison needs your machine | The release items in checklist section F | Done by you at release time (§6.6). Implementation and all other tests can proceed without it |

---

## 21. Functionality classes and data origin (final requirements 4 and 5)

### 21.1 The four classes

| Class | Definition | Hard rules |
|---|---|---|
| **Real** | Runs the actual protocol and changes or reads real, persisted state through the same code paths production would use | Audited normally. Never labelled as simulated. Available in every profile |
| **Lab-only simulation** | A labelled experiment that changes the **inputs** the real code sees, never the outcome | Exists only when `RECLAIM_LAB_MODE=true`, which is **off by default** in both profiles (`reclaim up --lab` or `scripts/start-local --lab` turns it on). Needs `simulation:run`. Every effect carries `simulated: true` in state, audit and API responses, and the UI shows a permanent **LAB MODE** banner plus a **SIMULATED** badge on affected items. No simulation writes a final status directly. A simulated peer outage makes the peer really refuse requests; detection, quorum loss and SAFE MODE are then real reactions |
| **Monitoring and metrics** | Observation only: Prometheus metrics, health checks, the advisory analyst (local LLM, §9.1) | **Never an input to any authorization, trust, quorum or revocation decision.** A test proves policy inputs contain no metric or analyst field. When the analyst is unavailable it says `UNAVAILABLE`, never a canned assessment. Metrics are labelled as metrics in the UI |
| **UI-only presentation** | Layout, animation, ordering, formatting, topology drawing, charts | Derived **only** from API data received in this session. Creates no state and no status. Animations never imply progress the backend hasn't reported |

### 21.2 Classification of every feature

| Feature | Class | Notes |
|---|---|---|
| `reclaim init`, `reclaim ea …`, manifests, directory, trust config | Real | |
| Login, sessions, RBAC, gateway assertions | Real | |
| Signing requests, `reclaim sign`, declaration, approval, rejection | Real | |
| Peer witnessing, proposals, votes, gossip, conflict and equivocation proofs | Real | |
| Epoch state machine, credential issuance, ledger transactions | Real | |
| Epoch revocation, issuer compromise, receipts, revocation status display | Real | |
| Audit chain, checkpoints, `audit verify`, export | Real | |
| `reclaim fault` (container, process and network faults), `reclaim relay` | Real | Real infrastructure faults run from the host. The UI only shows their observed effects |
| `reclaim fault byzantine` (lab peer build that double-votes) | Real fault, test build | A genuinely misbehaving process. Its build is never part of a release (§6.6) |
| The eight in-process scenarios (`/v2/lab/*`: peer offline flag, equivocation flag, IAM compromise flag, …) | Lab-only | Changes inputs only; labelled everywhere |
| `reset` | Lab-only | Clears lab flags and simulated state only (§8.4) |
| Payment test (`POST /api/v2/payment-test` → payment-api → ledger) | Real | A real transaction, with the ledger's real response; not a canned success |
| `/metrics`, Prometheus, health endpoints, `scripts/status` | Monitoring | |
| Advisory analyst (local Ollama) | Monitoring (advisory) | Optional; off when not configured; never decides |
| Topology layout, timelines, charts, colours, transitions | UI-only | Computed from API data |

### 21.3 Data-origin rules

- **D-1.** Every operational value the console displays comes from a gateway API response or SSE event, which reflects backend state. Operational values are: incidents, peers and peer states, quorum counts, recovery progress, epoch status, votes, revocation status, capsules and hashes, audit entries and verification results, metrics, and success or failure results.
- **D-2.** No hardcoded operational data or predetermined success responses anywhere in `frontend/src` or in any backend runtime path.
  - Peer IDs, names and addresses come from the EA manifest.
  - Empty states are real: a clean install shows "No incidents yet", not sample incidents.
- **D-3. Current state.** The repository's `frontend` branch is driven by fixtures today. In S10:
  - The fixture modules `src/data/mockData.ts`, `src/data/simulations.ts` (client-side random hashes and timers) and `src/lib/mockHash.ts` are **removed, with the reason in the commit message**.
  - The 11 files that import them are rewired to a typed API client.
  - Layout, components and navigation are kept, so this is not a template replacement.
- **D-4.** Fixtures exist only in tests: `*_test.go`, `tests/**`, `frontend/tests/fixtures/**`. Enforcement:
  - An ESLint `no-restricted-imports` rule forbids importing test paths from `src/`.
  - Every fixture contains the canary string `FIXTURE-ONLY-DO-NOT-SHIP`, and CI fails if the string appears in `frontend/dist/` or in any release binary.
- **D-5. Sample data.** The application has **no sample-data mode**. The demo is the real system, with lab mode for labelled simulations. A sample-data showcase, if ever wanted, would be a separate build with no backend connection and a permanent **SAMPLE DATA** banner. It is not part of this plan.
- **D-6. Legacy dashboard.** The Next.js `backend/dashboard` is removed from Compose and from every start script in S9, because the gateway serves the console.
  - Its source directory stays in the repository unchanged, marked legacy in the README. Nothing is deleted.

## 22. Frontend–backend integration contract (final requirement 6)

### 22.1 Rules

- **F-1. Actions are real.**
  - Every control that changes something calls exactly one gateway endpoint.
  - The UI reports success only after a `2xx` **and** after a refetch or SSE event shows the new backend state.
  - There are no optimistic updates for security state.
- **F-2. Status is real and dated.**
  - Every panel shows "as of" the server time of its data.
  - Updates arrive by SSE. If the SSE connection drops, the console falls back to polling every 3 s.
  - Data older than 10 s is marked **STALE**.
- **F-3. Failure is visible.**
  - An API error or timeout shows an explicit error state with the HTTP status and the server's message.
  - There is **no fallback data** and no cached sample.
  - Previously received real data may stay on screen **only** marked STALE with its timestamp.
  - Actions that depend on unknown state are disabled.
- **F-4. Permissions.**
  - Controls are shown or enabled from `/auth/session`, for display only. The server enforces.
  - A `403` is shown as "not permitted", never retried silently.
- **F-5. Signing.**
  - The page shows the canonical request block and its readable fields, and accepts the pasted signature block.
  - It shows the **server's** verification result, including the reason for a refusal.
- **F-6. Lab.** In lab mode the banner and badges required by §21.1 are always visible.
- **F-7. Session.** On expiry, all data in memory is dropped and the browser is redirected to login. Nothing is kept in `localStorage`.

### 22.2 The seven pages and their backend sources

| Page | Shows (all from the API) | Actions → endpoint |
|---|---|---|
| **Login** | Session state, lockout and error messages | `POST /auth/login`, `POST /auth/logout` |
| **Overview** | System state, quorum (eligible peers / 5), active epoch, issuer trust, recent audit events, SAFE MODE, lab banner | Read-only: `GET /api/v2/state`, `GET /api/v2/events` |
| **Peer Network** | The 5 peers from the manifest; liveness from mutually signed gossip; eligibility, quarantine and the reason; membership version | Read-only: `GET /api/v2/peers` (faults are run from the host) |
| **Incidents** | Incidents, declarations, approvals and rejections with their signers; issuer-compromise statements | Prepare a request: `POST /api/v2/sign-requests`. Submit: `POST /api/v2/incidents`, `/{id}/approve`, `/{id}/reject`, `POST /api/v2/issuers/{kid}/compromise` |
| **Recovery** | Epoch state machine, votes per peer, authorization hash, credential issuance, ledger acceptance, revocation status (`PENDING` / `EFFECTIVE AT LEDGER` / `EFFECTIVE (3-peer commit)` / `BYZANTINE-TOLERANT`) with `fence_txn_seq` | Revoke: `POST /api/v2/sign-requests`, then `POST /api/v2/epochs/{id}/revoke`. Status: `GET /api/v2/revocations/{hash}`. Payment test: `POST /api/v2/payment-test`, which makes payment-api perform a real transaction (§16.1) |
| **Security** | Trust capsule and provenance, witnesses, audit chain, checkpoints and anchors, VALID / INVALID / UNVERIFIED with reasons, audit export | `POST /api/v2/audit/verify`, `GET /api/v2/audit`, `/checkpoints`, `GET /api/v2/audit/export` |
| **Lab** (today's "Simulation") | Available scenarios, simulated effects (badged), with the real reactions next to them | `POST /api/v2/lab/{scenario}`, lab mode and `simulation:run` only. The page shows "Lab mode is off" otherwise |

### 22.3 Integration tests (Playwright against the real system profile)

- **Action contract.**
  - For every action, the network log shows exactly the endpoint in §22.2.
  - An **independent** API client then confirms that the backend state changed.
- **Failure injection.** The gateway is made to fail each endpoint in turn (500, timeout, 403, a dropped SSE connection). For each page the test asserts:
  - an error state is shown
  - no number or status without a STALE label
  - affected actions are disabled
- **No fixtures in the build.** The canary string is absent from `dist/`. A clean install renders real empty states.
- **Lab labelling.** With lab mode on, every simulated item carries the badge. With lab mode off, `/v2/lab/*` returns `404` and the Lab page says so.
