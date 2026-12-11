# Security model of RECLAIM v2

This page describes what the code on this branch protects, what it guarantees, under which assumptions, and — just as important — what it does **not** do. It summarises [docs/design/THREAT_MODEL_V2.md](docs/design/THREAT_MODEL_V2.md) (revision 3), which is the authoritative version, with every threat, control and test reference.

Words used carefully on purpose: RECLAIM is **not "decentralized"** (there is one Enrollment Authority, one coordinator, one gateway and one ledger); revocation is **not immediate** and **not global**; workload evidence is **not attestation**; the analyst is **not detection**.

---

## 1. What is protected, and against whom

**The two top goals of an attacker** are (a) to obtain a working recovery credential without a real, two-person-approved, peer-verified recovery, and (b) to keep using a credential or a stolen IAM key after it has been revoked. Everything below serves those two.

**Adversaries considered:** an outside attacker on the network; a thief of the normal-IAM signing key; one Byzantine peer; a malicious or compromised coordinator; a compromised gateway; a single malicious operator; a malicious workload host that lies about its binary; a flooder; a replaying attacker; an attacker who tampers with stored state or the audit log.

**Trust assumptions** (each is a real limit; if one fails, so do the guarantees that rest on it):

| | Assumption |
|---|---|
| T1 | The **EA key** is not compromised. Whoever holds it can enrol peers and operators and change the trust config. Keep it offline. |
| T2 | At most **one peer is Byzantine** (for the detection-backed guarantees). |
| T3 | The operator and approver keys of one incident are not controlled by the same adversary. A compromised operator **device** is a compromised key. |
| T4 | The **ledger** is not compromised — it is the enforcement point. |
| T5 | The Go standard library's `crypto/rand`, Ed25519, ECDSA P-256, SHA-256, PBKDF2, AES-GCM and TLS 1.3 are sound. |
| T6 | Each service's secret directory stays private to it (Compose: per-service mounts; local: one OS user's file permissions/ACLs — weaker, see RR16). |
| T7 | Clocks are within ±30 s. (The commit fence and Δ_read use only the ledger's monotonic clock, so they do not depend on this.) |
| T8 | There is **one** ledger instance; the trust fence is in-process. |
| T9 | The release signing key is offline and not compromised together with the maintainer's build machine. |

---

## 2. Controls, briefly

- **Identity everywhere.** Every service port is mTLS 1.3 with client certificates; route handlers accept only listed identities (default deny, 403). No plaintext listener, no TLS-off switch, no demo keys. All keys come from `crypto/rand` in `reclaim init`; private files are `0600` / current-user ACL and checked at start-up.
- **EA-signed configuration.** Membership, the operator directory, the trust config and trust capsules are signed by the offline EA key, versioned, and refused on rollback.
- **Two people, offline signatures.** Declarations, approvals, rejections, epoch revocations and issuer-compromise statements are signed by `reclaim sign` on the operator's own machine. It has no network code, decodes and re-hashes the request itself, shows every field, refuses self-approval, out-of-scope requests, expired or over-long requests and non-interactive use, and requires the incident ID to be typed. Its output is only `{domain, payload_hash, operator_id, key_fingerprint, signature}`. Every signature is domain-separated, so one for one action is useless for any other.
- **Independent peers.** Each of the five peers verifies the manifest, both operator signatures, roles from its own directory copy, the two-person rule, its own OPA policy, the trust capsule it witnessed, lifetimes and conflicts before it signs a vote, and fsyncs the vote first. Peers talk over libp2p (Noise, GossipSub) with a membership gater; every gossip message is signed, fresh, unreplayed and ≤ 32 KB. Double voting produces an equivocation proof that quarantines the peer and revokes both epochs.
- **A ledger that checks everything itself** — the three votes, declaration, approval, roles, issuer trust, scope, the certificate binding (`cnf.x5t#S256`) of the token, TTL and skew — and asks three peers for nonce-bound status on every recovery request. Fewer than three valid answers: 503 (fail closed). No LIVE caching.
- **The gateway is not trusted with authority.** It holds sessions (`__Host-` cookie, CSRF, Origin check, lockout, CSP) and forwards a signed assertion with **no roles**; every service re-derives permissions from its own directory copy and policy. The gateway never sees operator, peer, service, issuer, audit or EA private keys.
- **Audit** is canonical, hash-chained and signed, fsynced before it counts, and checkpointed every 25 events or 10 s; a checkpoint is anchored when 3 peers countersign it. Verification gives VALID / INVALID / UNVERIFIED and can be run outside the coordinator (`reclaim audit verify`).
- **Crash safety.** State is a write-ahead log (`len | sha256 | canonical record`), fsynced before acknowledgement, with torn-tail truncation and a refusal to start on corruption (`STATE_CORRUPTED`), and a single-writer lock.

---

## 3. Revocation: the exact semantics

Statements that restrict trust: an **epoch revocation** (from an operator with `recovery:revoke`, from an equivocation proof, or from evidence-backed votes of **two distinct** peers — never one), an **equivocation proof**, and an **`ISSUER_COMPROMISE`** statement. Peer *membership* revocation is a separate mechanism (EA manifest), with its own documents and domains.

| Effective point | Definition |
|---|---|
| `E_L` — effective at the ledger | The ledger commits the statement to its trust WAL under the **exclusive** trust fence and issues a signed receipt (`trust_seq`, `fence_txn_seq`) |
| `E_P` — effective through peers | The 3rd peer durably stores the revocation (the 4th for Byzantine tolerance) **plus Δ_read = 2 s** (epoch revocations only) |
| `E` | The earlier of the two (issuer distrust: `E_L` only) |

**Guarantees:**

- **No transaction under a revoked epoch or distrusted issuer commits after `E_L`**; every earlier one has `txn_seq ≤ fence_txn_seq`.
- **No transaction under a revoked epoch commits after `E_P`, even if every push to the ledger is suppressed** — when ≥ 3 peers hold it and none is Byzantine, or ≥ 4 hold it with at most one Byzantine.
- A request in flight at `E` is rejected with no partial effect. A retry with the same `Idempotency-Key` returns the original outcome or a fresh evaluation that sees the revocation.
- All of this survives a ledger crash at any point (the statement is fsynced before the receipt; the trust store loads before the listener opens).

**What the revoker sees:** `PENDING` (no guarantee yet) → `EFFECTIVE AT LEDGER` (with `fence_txn_seq`) → `EFFECTIVE (3-peer commit)` → `EFFECTIVE, BYZANTINE-TOLERANT`. No state is shown before its guarantee holds.

**Not claimed:** immediate revocation (propagation is eventual, shown as `PENDING`); retroactive revocation (earlier commits stand, identified by `fence_txn_seq`); revocation across a partition that cuts the revoker off from both the ledger and a peer majority; global revocation in services that do not implement the ledger's checks; multi-instance ledgers.

---

## 4. Residual risks

These are accepted by the design. Each is also stated where the threat model's register says users must see it.

| ID | Residual risk | Bound / mitigation |
|---|---|---|
| **RR1** | **A stolen IAM key works until someone declares `ISSUER_COMPROMISE`.** RECLAIM does not detect the theft for you. | Detection is human or evidence-driven. Stated on the Incidents page. |
| **RR2** | Issuer distrust is `PENDING` until the ledger's receipt. | Pushed by the coordinator and all peers, plus the ledger's 5-s pull. |
| **RR3** | An epoch revocation is `PENDING` before `E` (eventual propagation). | Typically milliseconds (direct push); ≤ 5 s anti-entropy with connectivity; never shown as effective early. |
| **RR4** | **No revocation guarantee across a partition that isolates the revoker** from the ledger and the peer majority. | The epoch expires anyway: lifetime ≤ 10 minutes. |
| **RR5** | With one Byzantine peer in the quorum intersection, two conflicting **approved** epochs can both reach 3 votes. | Detected by an equivocation proof, which revokes both and quarantines the peer; exposure ≤ epoch lifetime. Unapproved recovery is still impossible. |
| **RR6** | Revocation is not retroactive; there is a single ledger instance; Δ_read assumes a monotonic clock. | `fence_txn_seq` on the receipt (shown on the Recovery page) identifies every earlier commit. |
| **RR7** | Two Byzantine peers can revoke epochs (denial of service). | No compromise results; a new epoch needs the full two-person and quorum process. |
| **RR8** | Audit events after the last anchored checkpoint (≤ 25 events or 10 s) are protected only by the coordinator's signature. | Reported as UNVERIFIED (tail count shown on the Security page), never as VALID. |
| **RR9** | A careless or deceived operator signs a valid-looking wrong request; or the operator's device is compromised. | The second operator, peer policy and the short-code cross-check. See the operator guide. |
| **RR10** | **Workload digests are self-reported** — there is no hardware attestation. | EA provenance, 3 peer witnesses, certificate-bound workload identity. The Security page says so. |
| **RR11** | Release trust rests on first contact with the fingerprint, the maintainer's machine and release key, the toolchain, and possibly the same person holding the EA and release keys. | Fingerprint read-out at enrolment; reproducible builds. |
| **RR12** | **A compromised gateway can impersonate a logged-in operator for tier-1 actions** (views, the payment test, lab scenarios) and can show false data. | No tier-2 action (declare, approve, reject, revoke, issuer compromise) without the operator's own offline signature; the server verdicts can be re-checked with `reclaim audit verify`. |
| **RR13** | Lab noise during a real incident. | Lab mode is off by default, bannered, labelled `SIMULATED` everywhere, and audited. Do not run lab mode where it matters. |
| **RR14** | Advisory analyst output may mislead a human. | Advisory only, labelled so, and never an input to any decision. |
| **RR15** | **Single coordinator and gateway**: no recovery while either is down; an ACTIVE epoch becomes `ISSUER_LOST` when the coordinator restarts (the issuer key is never written to disk). | Fail-safe, not fail-open: a new recovery is needed. |
| **RR16** | **Local profile: every service runs as the same OS user**, so isolation is weaker than with containers. | Per-service secret directories with checked permissions. See [docs/WINDOWS.md](docs/WINDOWS.md). |
| **RR17** | **Login lockout can be abused to lock an operator out** (10 failures → 15 minutes, per account and per client address). | 15-minute bound; signing keys are unaffected. See the operator guide. |

---

## 5. Out of scope

- Hardware or TEE attestation.
- Threshold issuance (FROST) and coordinator or gateway high availability.
- Global revocation across services other than the ledger.
- Replicated or multi-instance ledgers.
- Retroactive revocation of transactions committed before `E`.
- Production key ceremony, HSM storage, certificate revocation (CRL/OCSP) and automated certificate rotation.
- Defence against a compromised EA key holder or a compromised release key holder.
- WAN deployment, NAT traversal and DHT discovery.

---

## 6. Implementation status and known gaps

The code-level limitations that remain on this branch (for example: OPA `go.sum` entries to be recorded with `go mod tidy`, base images not yet pinned by digest, no Unicode NFC normalisation in canonical JSON, no audit rotation at the 100 k-event ceiling, payment-api's assertion nonce cache kept in memory) are listed with their consequences in [docs/COMPLETION_REPORT.md §5](docs/COMPLETION_REPORT.md#5-known-limitations). The report also states which tests were executed and which were not.

## 7. Reporting a vulnerability

Please do not open a public issue. Contact the repository owner privately (GitHub → *Security* → *Report a vulnerability* if enabled), with the version or commit, the steps to reproduce and the impact you expect.
