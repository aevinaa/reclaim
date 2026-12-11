# RECLAIM v2 — Threat model (final, revision 3)

**Aligned with:**
- `ARCHITECTURE_V2.md` **revision 3 (final)**. Every "§" reference below points to a section of that document, unless it says "this document".
- `ACCEPTANCE_CHECKLIST.md`. Its item IDs appear in square brackets, for example [M8].

This document **replaces** `backend/THREAT_MODEL.md`.

**Status:** it describes the v2 design.
- The **Today** columns describe the current code, as reproduced in `ARCHITECTURE_REVIEW.md` (R = reproduced live).
- Nothing in this document is claimed as implemented until the checklist items it cites pass.

**Identifier scheme.** The prefixes are distinct, so no ID collides with the phase names S0–S12, the RBAC rules R1–R6 or the guarantees G-…:

| Prefix | Meaning |
|---|---|
| A | assets |
| X | adversaries |
| T | trust assumptions |
| SP, TA, RP, ID, DS, EP | spoofing, tampering, repudiation, information disclosure, denial of service and elevation-of-privilege threats |
| UI | interface threats |
| M | named threats with an attack, mitigation and limitation |
| RR | residual risks |

---

## 1. What we protect

| Asset | Why it matters | Where it lives |
|---|---|---|
| **A1** Ledger write access | The business outcome an attacker wants | ledger-service |
| **A2** Recovery authority (a live, ledger-accepted epoch) | Grants A1 when normal IAM is untrusted | Peers' signatures + the coordinator's per-epoch issuer key |
| **A3** Peer identity keys (×5) | Three of them make A2 | One per peer, never shared |
| **A4** EA root key | Defines the peers, the operators and the trust config | Offline |
| **A5** Operator signing keys | The two-person rule | `reclaim sign` on each operator's own machine, encrypted at rest |
| **A6** Normal IAM signing key | Normal access; the assumed-compromised component | normal-iam |
| **A7** Audit history | Accountability and evidence | Coordinator WAL + peer-held checkpoints |
| **A8** Trust state (membership, issuer distrust, epoch revocations, quarantine) | Decides what counts | Peers and ledger (durable); EA documents |
| **A9** Availability of recovery | The reason the system exists | Peers, coordinator, gateway |
| **A10** Integrity of the `reclaim` binary operators run | A tampered signer defeats the two-person rule | Release artifacts + the offline release signing key (§6.6) |
| **A11** Truthfulness of what operators see | Operators act on what the console shows | Gateway API and console (§21, §22) |
| **A12** Ordering between transactions and revocations | Decides whether a transaction slipped past a revocation | Ledger trust fence and store (§9.5) |

---

## 2. Adversaries

| ID | Adversary | Capabilities assumed |
|---|---|---|
| **X1** | Network attacker | Reads, injects, delays and replays on any network path; no keys |
| **X2** | IAM compromiser | Holds A6; can mint any normal token, including backdated ones |
| **X3** | Compromised coordinator | Full control of the coordinator process, disk and keys (audit key, epoch issuer keys) |
| **X4** | Compromised gateway | Full control of the gateway: sessions, assertion key, and the JavaScript it serves (so it can run any script in operators' browsers) |
| **X5** | Byzantine peer(s) | Holds 1 peer key (tolerated, with detection); the 2-key case is analysed too |
| **X6** | Malicious or deceived single operator | Holds one operator account and key |
| **X7** | Compromised workload | Holds payment-api's TLS key and runs arbitrary code in its place |
| **X8** | Repository reader | Knows all source code and committed files |
| **X9** | Crash and partition (non-malicious) | Processes die, restart or lose the network; clocks drift ≤ 30 s |
| **X10** | Release-channel attacker | Can replace downloadable artifacts or the published checksums; doesn't hold the offline release key |

---

## 3. Trust assumptions

- **T1.** The EA key (A4) is not compromised. It is the bootstrap root.
  - Whoever holds it can enrol peers and operators, and change the trust config.
  - Mitigations: offline storage, use only for signing documents, and every use leaves a versioned, audited document.
- **T2.** At most **one** peer is Byzantine, for detection-backed safety (§8.3).
  - With two, safety still holds against *unapproved* recovery, but conflicting approved epochs may not be prevented.
- **T3.** The Operator key and the Approver key for one incident are not controlled by the same adversary.
  - Each key lives in `reclaim sign` on that operator's own machine.
  - A compromised operator **device** counts as a compromise of that operator's key.
- **T4.** The ledger (resource service) is not compromised. It is the enforcement point.
- **T5.** `crypto/rand`, Ed25519, ECDSA P-256, SHA-256, PBKDF2, AES-GCM and TLS 1.3 in the Go standard library are sound.
- **T6.** Each host keeps each service's secret directory private to that service.
  - Docker: Compose secrets.
  - Local: filesystem permissions or ACLs of one OS user.
  - Local mode runs every service as the **same OS user**, so isolation is weaker than with containers. This is documented.
- **T7.** Clocks are within ±30 s of each other.
  - Peer statements, gossip and tokens depend on this.
  - The trust fence and Δ_read (§9.5) use **only the ledger's monotonic clock**, so they don't.
- **T8.** There is **one** ledger instance (§9.5.3). The trust fence is in-process.
- **T9.** The release signing key is kept offline and is not compromised together with the maintainer's build machine.
  - Operators obtain its fingerprint through the enrolment read-out (§5.3, §6.6), not only from the repository.

---

## 4. Threats and controls

**Columns:**
- **Today:** the current code (R = reproduced live).
- **v2 control:** the mitigation and its section, with checklist items in brackets.
- **Residual:** what remains after v2. These residuals are collected in §5 of this document.

### 4.1 Spoofing

| # | Threat | Today | v2 control | Residual |
|---|---|---|---|---|
| SP1 | X8 derives peer keys and forges a 3-of-5 quorum | **R: ledger accepted** | Random keys from `reclaim init`; EA-signed manifest; no runtime deterministic keys (§5) [B1, B5, B6] | None, if T1 and T6 hold |
| SP2 | X8 derives the normal-IAM key and mints tokens | **R: accepted** | Random IAM key (§5) [B6] | X2 remains (SP3) |
| SP3 | X2 mints valid normal tokens after compromise | **R: accepted unless an epoch is ACTIVE** | Signed `ISSUER_COMPROMISE`; the ledger distrusts the `kid` regardless of `iat`, durably (§9.2). Effective at `E_L`, with no commit after it (G-T1) [N1–N4, M8] | RR1, RR2 |
| SP4 | X1 calls coordinator, peer, ledger or payment routes anonymously | **R: anonymous credential obtained** | mTLS everywhere; per-route service identity; gateway sessions for humans (§6, §16) [C1–C4] | — |
| SP5 | X7 impersonates another workload | Possible over HTTP | mTLS identity → workload role; certificate-bound tokens (§9.4) [L2] | X7 *is* payment-api: limited to that role's scope |
| SP6 | X4 forges an operator's declaration, approval or revocation | n/a | Signed in `reclaim sign`, which X4 can't reach; peers and the ledger verify against the EA directory (§6.5) [E1–E7] | M1 |
| SP7 | X4 raises an operator's privileges by editing roles in its assertion | n/a | Assertions carry no roles; the coordinator, payment-api, peers and ledger resolve roles from the EA directory (R6) [D6, D7] | M2 |
| SP8 | Rogue peer joins the mesh | Blocked by membership gater | Unchanged, plus EA-signed manifest anti-rollback [I2, B8] | — |

### 4.2 Tampering

| # | Threat | Today | v2 control | Residual |
|---|---|---|---|---|
| TA1 | X3 alters an authorization after peers sign | Blocked (hash binding) | Unchanged, plus declaration and approval hashes bound in (§7.2) [K4] | — |
| TA2 | X3 asks peers to sign an unapproved or out-of-scope authorization | Peers sign any in-scope request | Peers require a valid declaration + a different approver + `recovery.rego` (§7, §8) [H3, J1] | — |
| TA3 | X3 runs two parallel epochs | No peer cross-check | One live authorization per peer, durable; gossip; conflict and equivocation proofs (§8) [H4, I4, I5] | RR5 |
| TA4 | X3 rewrites or truncates the audit chain | **R: truncation and forgery verify** | Canonical events, domain-separated signatures, checkpoints countersigned and stored by peers; INVALID/UNVERIFIED (§11) [Q1–Q4] | RR8 |
| TA5 | X3 hides a revocation from the ledger | Ledger trusts unsigned status | Peers push to the ledger; the ledger pulls digests; 3 nonce-bound LIVE statements ≤ 2 s old at commit; trust fence (§9.3, §9.5) [M2–M9, O1–O5] | RR3, RR4 |
| TA6 | Peer restarts and signs a conflicting vote | Vote memory lost | WAL vote record committed before signing (§12) [H5, R1] | Disk loss of a peer: it can't vote until re-enrolled |
| TA7 | Capsule substituted with an attacker digest | Peers witness any in-policy capsule | EA provenance required; validity period (§10) [H2] | RR10 |
| TA8 | State files tampered on disk | n/a | Record checksums; corrupt state refuses start (§12.1) [R2] | Disk access to a peer makes that peer Byzantine (T2) |
| TA9 | X10 distributes a modified `reclaim` binary that signs something other than it displays | n/a | Signed `SHA256SUMS`, reproducible builds, external verification (§6.6) [F1–F5] | M7, RR11 |
| TA10 | A transaction in flight commits after a revocation lands | Not considered | Trust fence, commit point, Δ_read, idempotency (§9.5) [M7–M11] | M6, RR6 |

### 4.3 Repudiation

| # | Threat | v2 control | Residual |
|---|---|---|---|
| RP1 | Operator denies declaring, approving or revoking | Their own key signs; the signature is stored in the incident record and the audit chain [Q6] | Shared accounts (a policy matter, not a technical one) |
| RP2 | Peer denies voting or acknowledging a revocation | Vote and ack signatures stored by the coordinator, the ledger and **other peers** (gossip) [I3] | — |
| RP3 | Coordinator denies a transition | Audit chain + peer-anchored checkpoints [Q2] | RR8 |
| RP4 | Ledger denies having received a revocation | Signed `REVOCATION_RECEIPT` with `trust_seq` and `fence_txn_seq` (§9.5.2) [M11] | — (T4) |

### 4.4 Information disclosure

| # | Threat | v2 control | Residual |
|---|---|---|---|
| ID1 | Secrets committed to Git | Seeds removed; `secrets/` and `state/` git-ignored; secret-scanning CI; the release key never in any deployment [A3] | Old commits keep the old, now useless demo seeds; they must never be used |
| ID2 | Browser obtains service, peer or operator secrets | Gateway serves only state and audit data; no key material in any API [D11] | — |
| ID3 | Token theft | Certificate-bound tokens; ≤ 120 s TTL; mTLS [L2, L3] | — |
| ID4 | `/api/state` leaks capsule digests (today used to get credentials) | Digests grant nothing; mTLS identity required [L1] | Digests remain visible to authorized viewers by design |

### 4.5 Denial of service

| # | Threat | v2 control | Residual |
|---|---|---|---|
| DS1 | Audit flooding (**R: +5,000 events in 2.4 s**) | mTLS-only ingestion, token buckets, aggregated rejection summaries, size ceiling [Q5] | A registered peer can still send at its rate limit |
| DS2 | Two Byzantine peers revoke every epoch | The 2-of-5 threshold; never a single peer [O1] | RR7 |
| DS3 | Peers down or partitioned | 3-of-5 tolerates 2 losses; SAFE MODE below that [G2] | ≥3 losses means no recovery (fail-safe) |
| DS4 | Coordinator or gateway down | No recovery while down; epochs survive restart, except `ISSUER_LOST` [K5] | Single coordinator and gateway (no HA in scope) |
| DS5 | Login brute force | Per-account and per-IP throttling and lockout [D2] | Lockout can be abused to lock out an operator |
| DS6 | Ledger fails closed when peers are unreachable | By design (§9.3.5) [M4] | Recovery transactions need ≥3 reachable peers (the same as authorization) |
| DS7 | Flood of revocation pushes stalls commits through the exclusive fence | Statements are verified and de-duplicated by hash **before** the fence; only new, valid statements take it, for milliseconds; pushes come only over mTLS from listed identities [M7, C3] | A registered peer can repeat valid but new statements only as fast as evidence exists |

### 4.6 Elevation of privilege

| # | Threat | v2 control | Residual |
|---|---|---|---|
| EP1 | Administrator bypasses quorum or approval | No role has both initiate and approve; Admin has neither; peers re-check (R1, R2) [D8, D9] | The EA holder can enrol accounts (T1) |
| EP2 | Operator approves their own request | R1, checked by gateway, coordinator, peers, ledger and `reclaim sign` [E4, D8] | Two accounts held by one human (T3) |
| EP3 | Workload requests extra permissions | Role ∩ token ∩ capsule ∩ epoch scope; any excess is denied [L4] | — |
| EP4 | `reset` lifts quarantine (**today**) | Quarantine lifted only by an EA manifest; reset is lab-only [J7, P4] | — |
| EP5 | A role supplied by the frontend is trusted | Roles only from the EA directory; UI permissions are display-only (R5, R6) [D6, V8] | — |
| EP6 | Policy bypass (`OPA_URL=embedded` skips today) | OPA library everywhere; error or undefined → deny; bundle hash pinned [G7, D8] | — |
| EP7 | Test-only code (failpoints, lab double-vote build, fixtures) shipped in a release and abused | Build tags; release CI rejects binaries containing them (§6.6) [F4] | — |

### 4.7 Interface threats

- **UI1. Misleading page from a compromised gateway (X4).** The page may display one request while the copied block contains another.
  - **Control:** the signature covers what `reclaim sign` decodes and shows, **not** what the page shows. Peers independently reject anything outside policy.
  - **Residual:** M1.
- **UI2. Clickjacking or CSRF.**
  - **Control:** `SameSite=Strict`, a CSRF token, an `Origin` check, `frame-ancestors 'none'` and a strict CSP with no inline script [D4, D5].
- **UI3. Misleading displayed state** (fabricated, stale or simulated). See M8 and M9.

---

### 4.8 Revocation and transaction ordering: the definitive semantics

This section restates §9.3 and §9.5 in threat-model terms. Every revocation threat below (M3–M6) is evaluated against these definitions.

**Statements that restrict trust:**
- an **epoch revocation (ER)**, from one of three sources:
  - an operator with `recovery:revoke`
  - an `EQUIVOCATION_PROOF`
  - evidence-backed `PEER_REVOCATION_VOTE`s from **two distinct** peers (never one)
- an **equivocation proof**
- an **`ISSUER_COMPROMISE`** statement

A peer membership revocation is a **separate** mechanism with its own documents and domains (§8.4), and it is not covered here.

**Effective points:**

| Name | Definition | Applies to |
|---|---|---|
| **`E_L`** (effective at the ledger) | The instant the ledger commits the statement to its trust WAL, under the **exclusive** trust fence. The signed receipt (`trust_seq`, `fence_txn_seq`) is produced after this point | ER, equivocation proof, issuer distrust |
| **`E_P`** (effective through peers) | The instant the 3rd peer durably stores the ER (the 4th, for tolerance of one Byzantine peer), **plus Δ_read = 2 s** | ER and equivocation proof only. Normal tokens never use the peer read path |
| **`E`** | Whichever of `E_L` and `E_P` comes first (for issuer distrust, just `E_L`) | — |

**When a transaction is authorized and committed:**
- **Authorized:** only inside the ledger's **shared** trust fence, after re-checking the trust store, the age of all 3 status statements (≤ Δ_read, measured on the ledger's monotonic clock), token and epoch expiry, and the idempotency key.
- **Committed:** the row is durable (PostgreSQL `COMMIT` with `synchronous_commit=on`, or WAL `fsync`) and has a `txn_seq`. A `201` response is sent only after the commit.

**Guarantees:**

| ID | Guarantee | Holds when | Checklist |
|---|---|---|---|
| **G-R1 / G-T1** | No transaction under the revoked epoch or distrusted issuer commits after `E_L`. Every earlier one has `txn_seq ≤ fence_txn_seq` | Always, once the ledger holds the statement (T4, T8) | M8, M9 |
| **G-R2 / G-T2** | No transaction under the revoked epoch commits after `E_P`, even if **every** push to the ledger is suppressed | ER stored on ≥3 peers and no Byzantine peer (G-R2); or ≥4 peers and ≤1 Byzantine (G-R3) | M8 (`TestFence_PeerPath*`), O5 |
| **G-T3** | A request in flight at `E` is rejected with no partial effect | Always | M7, M8 |
| **G-T4** | A retry with the same `Idempotency-Key` returns the original committed outcome, or a fresh evaluation that sees the revocation | Always | M10 |
| **G-T5** | G-T1 survives a ledger crash at any point (statement fsynced before the receipt; trust store loaded before the listener) | Always | M8, M11 |

**What the revoker is shown** (§9.3.2 item 6):

| State | Meaning |
|---|---|
| `PENDING` | No guarantee yet |
| `EFFECTIVE AT LEDGER` (with `fence_txn_seq`) | G-T1 holds |
| `EFFECTIVE (3-peer commit)` | 3 acks have arrived **and** 2 s have passed since the third; G-T2 holds |
| `EFFECTIVE, BYZANTINE-TOLERANT` | The same with 4 acks |

No state is displayed before its guarantee holds [O3, N5].

**Explicitly not claimed:**
- **Immediate revocation.** Between issue and `E`, propagation is **eventual**, and shown as `PENDING`.
- **Retroactive revocation.** Transactions committed before `E` stand, and are identified by `fence_txn_seq`.
- **Revocation across a partition** that separates the revoker from both the ledger and a peer majority (M5).
- **Global revocation** in services that don't implement the ledger's checks.
- **Multi-instance ledgers** (T8).

---

### 4.9 Named threats: attack, mitigation, remaining limitation

#### M1. Malicious JavaScript attempting to use operator signing keys

- **Attack.** A compromised gateway (X4) or an XSS bug runs script in the operator's browser. With browser-held keys, even non-extractable WebCrypto keys, a script could call `sign()` on any payload without the operator noticing.
- **Mitigation (§6.5):**
  - **No operator key exists in the browser.** Keys live in `reclaim sign`, which has no network listener, URL handler or extension, so no script can reach it.
  - Signing needs the operator to paste the request, read the fields the signer decoded **itself**, type the incident ID and enter the passphrase.
  - The signer rejects unknown domains, expired or over-long requests and self-approval.
  - Signatures are bound to domain and payload hash.
  - Optional short-code cross-check between the two operators.
  - Checklist: [E1–E7].
- **Remaining limitation:**
  - An operator who signs a *different but valid-looking* request without reading the signer's display.
  - Malware on the operator's own machine (T3).
  - In both cases the second operator and peer policy still stand. See RR9.

#### M2. Compromised gateway assertions containing forged roles

- **Attack.** X4 signs assertions that claim admin or approver roles for a logged-in operator, or that name an operator who isn't logged in.
- **Mitigation (§6.4, R6):**
  - Assertions carry **no roles**. The coordinator, and payment-api for `payment:test`, resolve roles from **their own EA-verified directory**.
  - Assertions bind the method, path and body hash, use a nonce, and expire within 30 s.
  - Every tier-2 action needs the operator's **own signature**, which X4 can't produce. Peers and the ledger re-verify roles from the directory.
  - Checklist: [D6, D7, L6].
- **Remaining limitation.** X4 can impersonate any enrolled operator for **tier 1** actions:
  - reading data visible to that operator
  - preparing signing requests (which change nothing)
  - triggering payment tests: real transactions, each fully verified by the ledger and limited to the credentials payment-api legitimately holds
  - lab simulations, if lab mode is on

  It cannot declare, approve, reject, revoke or declare issuer compromise. See RR12.

#### M3. Delayed or selectively propagated revocations

- **Attack.** A Byzantine peer (X5) or the coordinator (X3) holds back an ER, or forwards it only to some peers, so that the ledger keeps accepting the epoch.
- **Mitigation (§9.3.2):**
  - Every holder pushes the ER **directly to the ledger** and gossips it.
  - Anti-entropy digests run every 5 s among peers, and the ledger pulls a digest from a random peer every 5 s.
  - Durable acks define the 3-peer and 4-peer commits.
  - The ledger receipt marks `E_L`.
  - The revoker sees `PENDING` until a guarantee in §4.8 holds.
  - Checklist: [O2, O3, O4].
- **Remaining limitation.** Before `E`, revocation is eventual. If X3 and X5 together suppress every push **and** the holders stay ≤ 2, the ledger may keep accepting until a third honest peer stores the ER. See RR3.

#### M4. Stale or replayed peer status responses

- **Attack.** A peer that hasn't received the ER answers LIVE, or an attacker replays an old LIVE statement.
- **Mitigation (§9.3.3, §9.5):**
  - Each statement is bound to a **ledger-chosen nonce**, the current membership version and a peer clock within ±30 s.
  - The ledger needs **3** LIVE statements, and they must be **≤ 2 s old at commit** (ledger monotonic clock).
  - LIVE is never cached.
  - A statement that includes a verifiable ER causes an immediate rejection and is stored.
  - A bare `REVOKED` from a single peer counts as not LIVE, not as a revocation.
  - Checklist: [M3, M5, M6, M8].
- **Remaining limitation.** With only 2 holders, three queried peers can all honestly be stale. That is the `PENDING` window of RR3. The two revoking peers push to the ledger at once, so in practice `E_L` closes it unless those pushes are blocked.

#### M5. Revocation during a network partition

- **Attack or failure.** A revocation is issued on one side of a partition. The ledger is on the other side, with ≥ 3 peers that never receive it.
- **Mitigation:**
  - A ledger that can reach fewer than 3 peers accepts **no** recovery transactions.
  - The revocation stays `PENDING` and is shown that way.
  - On heal, pushes and anti-entropy deliver it, and `E_L` follows.
  - Epochs last at most 10 min.
  - Checklist: [G3, M4].
- **Remaining limitation.** Revocation can't be guaranteed across a partition that separates the revoker from both the ledger and a peer majority. The majority side's ledger may keep honouring the epoch until heal or expiry. This is inherent to staying available on the majority side. See RR4.

#### M6. Transaction in flight while a revocation arrives

- **Attack.** An attacker holding a recovery credential for an epoch about to be revoked (or a stolen-IAM token about to be distrusted) times requests so that they pass early checks before the revocation and commit after it. Variants:
  - a slow status read that returned LIVE before the peers stored the ER
  - a retry after a timeout
  - a ledger crash between the revocation's fsync and its receipt
- **Mitigation (§9.5):**
  - Authorization happens **only inside the shared trust fence**, against the current trust store (G-T1).
  - Statements must be ≤ Δ_read old at commit (G-T2).
  - One database transaction per request (G-T3).
  - Idempotency keys (G-T4).
  - Statement fsynced before receipt; trust store loaded before listener (G-T5).
  - Verified by failpoint tests under `-race` and by the real-process `revocation_race` system test.
  - Checklist: [M7–M11].
- **Remaining limitation:**
  - Transactions committed before `E` stand (not retroactive; identified by `fence_txn_seq`).
  - Before `E`, ordering is as in M3–M5.
  - Holds for one ledger instance (T8).
  - Δ_read depends on the ledger's monotonic clock advancing at roughly real-time rate (it isn't paused or slewed by more than a fraction of 2 s).
  - See RR6.

#### M7. Tampered or substituted `reclaim` binary

- **Attack.** X10 replaces the operator's download, or a release asset, with a version that shows the expected request but signs a different one, or exfiltrates the key or passphrase.
- **Mitigation (§6.6):**
  - Reproducible builds from a signed tag, compared between CI and the maintainer's machine.
  - `SHA256SUMS` signed with an offline release key that is separate from the EA, operator and service keys.
  - Operators verify with `ssh-keygen -Y verify` and a hash tool, never with the binary itself.
  - The fingerprint is read out at enrolment and also pinned in the EA trust config.
  - No network access and no auto-update in `reclaim sign`.
  - Checklist: [F1–F5].
- **Remaining limitation** (RR11):
  - First-contact trust in the fingerprint.
  - A compromised maintainer machine **and** release key.
  - Trust in the Go toolchain and in `sum.golang.org`.
  - Replacement after verification by malware on the operator's machine (T3).
  - In this project, the same person may hold the EA and release keys.
  - Even then, a bad signer affects one operator: the second operator and peer policy still apply.

#### M8. Fabricated, stale or fallback data in the console

- **Attack or failure.** The console shows hardcoded or cached sample data, or the last known state, while the backend is unreachable or has changed. An operator then decides on a false picture.
  - Today, the `frontend` branch renders entirely from fixtures (`mockData.ts`, `simulations.ts`, `mockHash.ts`).
- **Mitigation (§21.3, §22):**
  - Every operational value comes from the API.
  - The fixture modules are removed; an ESLint rule and a CI canary check keep fixtures out of the build.
  - There is no fallback data.
  - Panels show an "as of" time and turn STALE after 10 s.
  - Errors are explicit, and actions are disabled when state is unknown.
  - Success is shown only after the backend confirms the new state.
  - Checklist: [V1–V11, W1–W7].
- **Remaining limitation.** X4 can still feed false data to the console (tier 1). It can't turn that into a signature, because the signer shows the true request (M1). Operators cross-check critical state with `reclaim audit verify` and the short code. See RR12.

#### M9. A simulation mistaken for a real event, or the reverse

- **Attack or failure.** Lab effects look like a real compromise or outage, or a real event is hidden behind lab noise.
- **Mitigation (§21.1):**
  - Lab mode is off by default and needs `--lab` plus `simulation:run`.
  - `simulated: true` appears in state, audit and API responses.
  - The UI shows a permanent LAB MODE banner and SIMULATED badges.
  - Simulations change inputs only; the reactions are real code paths.
  - Real faults are host-side and never marked simulated.
  - With lab mode off, lab routes return `404`.
  - Checklist: [T1–T3, V10, W7].
- **Remaining limitation.** With lab mode on, a holder of `simulation:run` can create labelled, audited noise during a real incident. See RR13.

#### M10. Metrics or the analyst influencing trust decisions

- **Attack.** An attacker manipulates metrics, or the analyst's input, so that the system or an operator acts on it.
- **Mitigation (§21.1):**
  - Metrics and the advisory analyst are **never** inputs to authorization, quorum, trust or revocation; a test inspects policy inputs.
  - An unavailable analyst reports `UNAVAILABLE`, never a canned result.
  - Analyst output is labelled advisory.
  - Checklist: [U2, U3].
- **Remaining limitation.** A human may be swayed by a misleading advisory assessment. Any action they take still needs signatures, a second operator and peer verification. See RR14.

---

## 5. Residual risk register

Every residual risk accepted by the design, its bound, and where users are told about it. Checklist Z1–Z2 requires each one to appear in the user documentation.

| ID | Residual risk | Bound | Where disclosed |
|---|---|---|---|
| RR1 | A stolen IAM key works until someone declares `ISSUER_COMPROMISE` | Detection is human or evidence-driven | SECURITY.md; Incidents page |
| RR2 | Issuer distrust is `PENDING` until the ledger receipt | Pushes from coordinator and all peers, plus the 5-s ledger pull | Incidents page status |
| RR3 | ER `PENDING` window before `E` (eventual propagation) | Typically ms (direct push); ≤ 5 s anti-entropy with connectivity; never shown as effective | Recovery page status; §4.8 |
| RR4 | No revocation guarantee across a partition that isolates the revoker | Epoch lifetime ≤ 10 min | SECURITY.md; M5 |
| RR5 | With one Byzantine peer in the quorum intersection, two conflicting approved epochs can both reach 3 votes | Detected by an equivocation proof; exposure ≤ epoch lifetime | SECURITY.md; §8.3 |
| RR6 | Revocation isn't retroactive; single ledger instance; monotonic-clock assumption for Δ_read | `fence_txn_seq` identifies earlier commits | SECURITY.md; receipt shown on the Recovery page |
| RR7 | Two Byzantine peers can revoke epochs (DoS) | No compromise; a new epoch needs the full two-person and quorum process | SECURITY.md |
| RR8 | Audit events after the last anchor (≤ 25 events or 10 s) are protected only by the coordinator's signature | Anchors every 25 events or 10 s | Security page (UNVERIFIED tail) |
| RR9 | A careless or deceived operator signs a valid-looking wrong request; or the operator's device is compromised | The second operator, peer policy, short code | Operator guide |
| RR10 | Workload digests are self-reported (no hardware attestation) | EA provenance + 3 witnesses; certificate-bound identity | SECURITY.md; Security page wording |
| RR11 | Release trust: first-contact fingerprint, maintainer machine + release key, toolchain trust, possibly the same holder for EA and release keys | Fingerprint read-out; reproducible builds | Operator guide; README |
| RR12 | A compromised gateway impersonates operators for tier-1 actions and can show false data | No tier-2 action without the operator's signature | SECURITY.md |
| RR13 | Lab noise during a real incident | Off by default; labelled and audited | DEMO.md; Lab page |
| RR14 | Advisory analyst output may mislead a human | Advisory only; no decision input | Overview / Incidents labels |
| RR15 | Single coordinator and gateway: no recovery while either is down; an ACTIVE epoch is lost on coordinator restart (`ISSUER_LOST`) | Fail-safe, not fail-open | SECURITY.md |
| RR16 | Local profile: all services run as one OS user (weaker isolation than containers) | Per-service secret directories | Windows setup guide |
| RR17 | Login lockout can be abused to lock out an operator | 15-min lockout | Operator guide |

---

## 6. Attack trees for the two top goals

**G1: get a ledger write accepted without legitimate authority.**
- **Use a normal-IAM token**
  - Forge it with the derived key → blocked: random key (SP2)
  - Mint it with the stolen key (X2) → accepted only until `E_L` of `ISSUER_COMPROMISE`; afterwards rejected regardless of `iat`, including in-flight requests (SP3, G-T1)
- **Use a recovery token**
  - Request it anonymously → blocked: mTLS identity (SP4)
  - Steal and replay it → blocked: certificate binding (ID3)
  - Get one under a forged quorum
    - Derived peer keys → blocked (SP1)
    - Malicious coordinator + 2 Byzantine peers → still needs 1 honest peer, and an honest peer needs a valid two-person approval (TA2, T2, T3)
  - Keep using a revoked epoch → from `E` on, every commit is refused (G-T1/G-T2). Before `E`, it is eventual and shown `PENDING` (M3–M5)
  - Race a revocation with an in-flight transaction → blocked from `E` by the fence and Δ_read; retries resolved by idempotency (M6)
- **Subvert an operator**
  - Use the key from the browser → there is no key there (M1)
  - Give them a tampered signer → signed, reproducible releases verified externally (M7)
  - Show them false state → the signer shows the true request; peers re-verify (M1, M8)
  - Raise their privileges in the gateway → roles come from the directory, not assertions (M2)

**G2: erase or falsify evidence.**
- Rewrite history → INVALID against peer-held anchors (TA4)
- Truncate → INVALID or UNVERIFIED
- Flood → bounded and summarized (DS1)
- Deny receiving a revocation → signed receipt (RP4)
- Residual: RR8.

---

## 7. Explicitly out of scope

- **Hardware or TEE attestation.** Workload evidence is identity plus claimed digests.
- **Threshold issuance (FROST) and coordinator or gateway high availability.**
- **Global revocation** across services other than the ledger.
- **Replicated or multi-instance ledgers** (T8).
- **Retroactive revocation** of transactions committed before `E`.
- **Production key ceremony, HSM storage, certificate revocation (CRL or OCSP) and automated certificate rotation.**
- **Defence against a compromised EA key holder or a compromised release key holder** (T1, T9).
- **WAN deployment, NAT traversal and DHT discovery.**

---

## 8. Traceability

| Threat area | Architecture | Checklist |
|---|---|---|
| Key derivation and forged quorum (SP1, SP2) | §5 | B1–B11 |
| Anonymous access (SP4) | §6, §16 | C1–C4 |
| Gateway, sessions, roles (SP7, M2, UI2) | §6.1, §6.4 | D1–D11 |
| Operator signing (SP6, M1) | §6.5 | E1–E8 |
| Release integrity (TA9, M7) | §6.6 | F1–F5 |
| Real faults and partitions (DS3, M5) | §15 | G1–G8 |
| Peer validation and cross-check (TA2, TA3, TA6) | §7, §8 | H1–H8, I1–I6 |
| Credentials and workloads (SP5, ID3, EP3) | §9.4 | L1–L6 |
| Revocation, ordering and the fence (TA5, TA10, M3–M6, §4.8) | §9.3, §9.5 | M1–M11, O1–O6 |
| Issuer compromise (SP3) | §9.2 | N1–N5 |
| Membership and quarantine (EP4) | §8.4 | P1–P4 |
| Audit (TA4, RP3, DS1) | §11 | Q1–Q6 |
| Persistence (TA6, TA8) | §12 | R1–R5 |
| Lab, monitoring, UI truthfulness (M8–M10) | §21, §22 | T1–T3, U1–U4, V1–V11, W1–W7 |

---

## Revision history

| Revision | Changes |
|---|---|
| 3 (final) | Aligned with architecture revision 3 and the acceptance checklist. Distinct ID prefixes (SP/TA/RP/ID/DS/EP/UI). New assets A10–A12 and adversary X10. Assumptions T7–T9. New §4.8 defining effective points, commit point and guarantees G-R1–G-R3 / G-T1–G-T5. M6–M10 (in-flight race, binary authenticity, UI truthfulness, lab labelling, monitoring). New rows TA9, TA10, RP4, DS7, EP7. Residual risk register (§5). Traceability (§8) |
| 2 | Operator keys moved to `reclaim sign`; M1–M5 (correction C); revocation push and read-quorum rows; role-forgery row |
| 1 | Initial v2 threat model |
