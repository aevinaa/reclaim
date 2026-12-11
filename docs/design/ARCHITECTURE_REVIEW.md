# RECLAIM — Architecture drift review (original vs current)

Status: **Phase 1, investigation only.**
- No file in the repository was changed.
- Every "confirmed" item below was reproduced or traced in code on 10 Dec 2026.

---

## 1. Verdict

- The system has **not** collapsed into one process.
  - Five peers really run as five separate processes or containers.
  - Each holds its own signing key and in-memory state.
  - Each answers identity challenges and signs votes itself.
- But the distributed **security** properties have drifted badly in the configurations that are actually run: Docker Compose, the Windows launcher and the Linux launcher.
  - Every private key (all five peers, normal IAM, the audit signer) is **derived from a public text label**, so anyone who has read the source holds all of them.
  - All traffic is **plain, unauthenticated HTTP**. mTLS exists in the code but no launcher or Compose file turns it on.
  - Recovery is **hub-and-spoke through one coordinator**. Peers exchange only liveness gossip and never see or check each other's votes.
- **Demonstrated result:** using only the public seed formula and **no running peer**, I produced a "3-of-5 quorum" authorization. An unmodified ledger accepted the resulting credential (HTTP 201).
- In the default deployment, the quorum is therefore **not** an independent control. It holds only in the opt-in mTLS + generated-keys profile, which is currently exercised by one in-process Go test and nothing else.

---

## 2. How this was checked

- **Code tracing:**
  - `cmd/phoenix`, `phoenix/peer`, `phoenix/coordinator`, `phoenix/quorum`
  - `apps/ledger`, `apps/normaliam`
  - `internal/httpx`, `docker-compose.yml`, `Dockerfile`, `scripts/`, `tools/keygen`
- **Live runs:** the real `phoenix` binary, as **9 separate OS processes** with the same environment as `start-local.ps1`.
  - Built from your repository source in the offline harness: Go 1.24.7, with stand-ins for libp2p and pgx transport only.
  - The harness lives outside the repository.
- **Docker:** not available in this environment.
  - Compose was checked statically: it parses and its structure was reviewed.
  - The `golang:1.27.1` base image tag exists on Docker Hub.
  - **No container was built or started.**
- **Git:** the backend's history begins with one commit, "Initial commit: Cloud P2P Phoenix protocol" (6 Sep 2026), which already contains libp2p and the coordinator.
  - No earlier HTTP+mTLS peer-to-peer version exists in any repository you sent.
  - "Original" below therefore means **your stated design**, not recovered code.

---

## 3. Your ten questions

| # | Question | Answer | Evidence |
|---|---|---|---|
| 1 | Five independently running peer processes? | **Yes** | `PHOENIX_MODE=peer` × 5 in Compose and both launchers; 9 processes observed live |
| 2 | Own private key and own state? | **Own state: yes (in memory only). Own key: no in practice** | Committed seeds equal `sha256("PHOENIXMESH-DEMO-SEED:peer-N")`; nothing persisted to disk |
| 3 | Peers communicate and validate each other independently? | **Only liveness** | libp2p gossip carries just `PEER_HELLO` and `PEER_HEARTBEAT`, which are signature- and replay-checked. No vote, authorization or incident traffic flows peer to peer |
| 4 | Can the coordinator authorize without three independent signatures? | **Honest coordinator: no. Default deployment: yes, anyone can** | Collector counts distinct members with valid vote-domain signatures; ledger re-verifies. But the keys are public, so a forger with no peers passed the ledger (HTTP 201) |
| 5 | Genuinely isolated, or objects in one process? | **Separate processes, weakly isolated** | Peers' `/admin/offline`, `/admin/online` and `/lab/equivocate` are unauthenticated; the coordinator toggles them; Compose puts peers on one flat network with the app services |
| 6 | Does Compose launch the real peer network? | **Yes, structurally** | `peer-1`…`peer-5` services, libp2p bootstrap by DNS, coordinator, ledger, Postgres, OPA, Prometheus |
| 7 | Are Dockerfile and Compose functional? | **Not verified (no Docker here).** Statically plausible | YAML parses; base images exist; no healthchecks except Postgres; launches the **legacy** Next.js dashboard, not the current console; mTLS never enabled |
| 8 | Same architecture locally without Docker? | **Yes for processes; no for security** | `start-local.ps1` and `scripts/start-backend.sh` run all 9 processes, HTTP and demo keys only; no local mTLS profile or certificate tooling |
| 9 | Does the demo genuinely show failure, partition, compromise and recovery? | **Recovery: yes. The rest are in-process flags** | `kill-peer` sets a mute flag on peer-5 only (the process keeps running); "partition" is the same flag; "compromise" is a flag that makes the peer incriminate itself; no restart, coordinator-failure or real network-split scenario |
| 10 | What was removed, replaced or weakened? | See §5 | D1–D12 |

---

## 4. Original intent vs current implementation

| Property | Original intent (your description) | Current implementation | Status |
|---|---|---|---|
| Peer runtime | 5 independent processes or containers | 5 processes (local) or 5 containers (Compose) | **Preserved** |
| Peer key generation | Generated independently per peer | Derived from public label `PHOENIXMESH-DEMO-SEED:peer-N`, committed in Compose and scripts. `tools/keygen -out` makes random keys but nothing uses them by default | **Weakened (broken)** |
| Peer state | Independent per peer | Per process, memory only; lost on restart; flags settable by the coordinator | **Partly preserved** |
| Peer↔peer channel | Authenticated HTTP + mTLS | libp2p Noise + GossipSub, membership-gated, liveness only; no peer-to-peer HTTP. The mTLS route policy lets peers accept **only** the coordinator | **Replaced and narrowed** |
| Service channel (coordinator, peer, ledger) | mTLS | Plain HTTP by default; mTLS opt-in (`PHOENIX_TLS_MODE=mtls`), never enabled by Compose or launchers | **Weakened** |
| Independent validation of authorization | Each peer validates | Each peer checks structure, the 10-min lifetime, threshold, scope ⊆ a capsule it witnessed, and one authorization per epoch ID | **Preserved and improved** |
| Decision to recover | Peers contribute votes | Peers sign **automatically on request**; no peer holds independent incident evidence or a human approval | **Weakened** |
| Vote collection / quorum | 3-of-5 distributed quorum | Coordinator collects (hub-and-spoke); ledger re-verifies the 3 signatures | **Preserved in logic; centralized in flow** |
| Credential issuance | Bound to quorum | Coordinator holds the epoch issuer key; ledger checks token ↔ signed authorization binding | **Preserved, but coordinator-held** |
| Revocation / status | — | Reported by the coordinator, **unsigned**; ledger trusts it | **Centralized** |
| Quarantine authority | — | Coordinator alone; `reset` clears all quarantine and drops the epoch | **Centralized** |
| Audit | — | One coordinator chain in memory; signer key derivable from public text; truncation undetectable | **Weak** |
| Docker role | Demonstrate isolation and independence | Launches containers, but with shared keys, plain HTTP and a flat network; failures injected by API flags, not containers | **Weakened** |
| Frontend in Compose | — | Legacy dashboard; current console not containerized | **Drifted** |

---

## 5. Every deviation and its consequence

### D1. Peer keys are not independently generated (Critical, demonstrated)
- `docker-compose.yml`, `backend/scripts/start-local.ps1` and `scripts/start-backend.sh` ship seeds equal to `sha256("PHOENIXMESH-DEMO-SEED:peer-N")`.
- `tools/keygen -demo` prints them.
- **Consequence:**
  - All five "independent" identities are one shared secret, and that secret is public.
  - A 3-of-5 quorum can be forged with zero peers.
  - **Reproduced:** forged authorization → unmodified ledger → `HTTP 201 accepted`.

### D2. Normal-IAM and audit signing keys are public (Critical, demonstrated)
- When no key file is configured, `DeterministicKey("normal-iam")` and `DeterministicKey("audit-signer")` derive the keys from public labels, and that is the default outside mTLS.
- **Consequences:**
  - A token forged offline was accepted by the ledger (HTTP 201), including after IAM was declared compromised and while an epoch was voting.
  - A fabricated audit chain verifies against the live coordinator's public key.

### D3. mTLS designed but not deployed (Critical)
- `internal/httpx/security.go` implements mutual TLS and per-route service identity. Compose, both launchers and the console all use plain HTTP.
- The only mTLS run is `tests/e2e/mtls_test.go`, where all nine services are goroutines in **one** test process.
- **Consequences:**
  - Any network client can declare, vote, burn, reset, inject faults, and **obtain recovery credentials**. Reproduced: an anonymous `curl` got a token and wrote to the ledger.
  - The plaintext ledger→coordinator call is the path a forger uses for D1.

### D4. Peer-to-peer reduced to liveness gossip (High)
- Peers never receive other peers' votes, the authorization other peers saw, or the coordinator's current epoch from anyone but the coordinator.
- **Consequences:**
  - Peers cannot detect the coordinator equivocating: offering different authorizations under different epoch IDs to different peers, or running parallel epochs.
  - Partition safety rests entirely on there being a single coordinator.

### D5. Coordinator is a trusted single point (High)
- It alone:
  - holds the epoch state machine
  - holds the issuer private key
  - holds the audit key
  - decides quarantine
  - can `reset` (lifting quarantine and dropping the active epoch)
- The ledger accepts its **unsigned** `status` and `revocation_state`.
- **Consequences:**
  - A compromised coordinator cannot forge votes if keys are real.
  - But it can mint credentials within an authorized scope at will, hide a revocation, clear quarantine, choose when peers are asked to sign, and rewrite the audit history.
  - Loss of the coordinator loses all recovery state.

### D6. Peers do not independently decide that recovery is warranted (High, architectural)
- Peers sign whenever asked, provided the request is well formed and in scope.
- Capsule content (image digest, config hash) is chosen by the coordinator; peers witness any capsule that passes a shape check.
- **Consequence:** the quorum limits **what** can be authorized, not **whether** recovery should happen.

### D7. Peer state is not durable (Medium)
- Vote records and witnessed capsules are in memory.
- **Consequence:** after a restart a peer can sign a *different* authorization for an epoch ID it already voted on (code-traced, not yet reproduced live). Message sequence numbers restart from the clock.

### D8. Weak peer isolation (Medium)
- `/admin/offline`, `/admin/online` and `/lab/equivocate` are unauthenticated in default mode; `/admin/online` also clears the equivocation flag.
- Compose:
  - one `mesh` network shared by peers, ledger, payment, OPA, Prometheus and the dashboard
  - peer secrets in environment variables
  - no per-peer volumes

### D9. Failure scenarios are simulated by flags (Medium)
- "Peer failure" and "partition" are the same mute flag, on peer-5 only; the process and its HTTP endpoint keep running.
- "Compromise" is a flag that makes the peer sign two conflicting answers to one challenge, so the peer cooperates in its own detection. A real compromised peer would simply sign.
- **Not demonstrated:**
  - a real process crash or restart
  - a container stop
  - a network split between peer groups
  - coordinator failure
  - a coordinator restart mid-epoch

### D10. Policy enforcement differs by environment (High)
- Compose sends workload decisions to OPA. The local launchers use `OPA_URL=embedded`, which **skips OPA entirely**.
- `policy/peer.rego` and `policy/recovery.rego` are never evaluated anywhere.
- The OPA call is made while holding the coordinator's main lock.

### D11. Compose and the current product have diverged (Medium)
- Compose builds the legacy Next.js dashboard, not the current React console.
- Automatic recovery defaults to **on**: with no `PHOENIX_AUTO_RECOVERY` set, the coordinator declares and collects votes itself.

### D12. No multi-process or container test in the repository (Medium)
- All distributed tests run services as goroutines in one process.
- My nine-process runs used an external harness; the repository has no equivalent.

---

## 6. What was preserved, and is worth keeping

- Five separate peer processes and containers, one binary per mode.
- Ed25519 signatures, with domain separation between capsule witness and epoch vote signatures.
- Peer-side checks: canonical authorization hash, threshold of 3, 10-minute maximum lifetime, credential TTL ≤ 120 s, scope ⊆ a witnessed capsule, one authorization per epoch.
- Quorum counting: only distinct registered members, exact authorization hash, valid signature.
- Ledger re-verifies the 3 signatures itself and binds each token to the signed epoch, its expiry and its scope.
- libp2p admission restricted to registered keys (Noise); gossip messages signature- and replay-checked.
- A working mTLS implementation with per-route service identity, and a random-key generator (`tools/keygen -out`).
- Clear state machine module (`phoenix/recovery/epoch.go`), although two code paths bypass it (§7).

---

## 7. Phase 1 security findings verified so far

These are the 15 issues you listed, each checked against the current code.

| # | Issue | Current status | Basis |
|---|---|---|---|
| 1 | Witness endpoint signs arbitrary strings | **Fixed.** Peer receives the full capsule and hashes it itself | `peer/server.go` `witness` |
| 2 | No domain separation witness vs vote | **Fixed** | `crypto/domain.go`; tests exist |
| 3 | Peers don't validate full authorization | **Fixed** (structure, lifetime, scope, capsule binding, one vote per epoch) | `peer/authorization.go`, `recovery/policy.go` |
| 4 | No maximum epoch lifetime | **Fixed**: 10 min, enforced by peer and ledger on their own clocks | `recovery.ValidateAuthorization` |
| 5 | Coordinator can lift quarantine | **Partly**: restore and kill keep quarantine; `reset` clears all quarantine and discards the epoch, and is unauthenticated in default mode | `server.go` `action` |
| 6 | Expiry / ignored transition errors | **Partly**: degrade/restore failures are now audited; expiry is still written directly | `refreshLocked` |
| 7 | Ledger trusts normal-IAM tokens after compromise | **Open, Critical**: refused only while an ACTIVE epoch covers the resource; accepted after "compromise", during voting, and after epoch expiry. **Reproduced** | `ledger/recovery.go` |
| 8 | Capsule trusted after witness quarantine | **Fixed**: witnesses are recomputed on quarantine and before reset | `applyEvidenceLocked` |
| 9 | Unauthenticated audit flooding | **Open, High**: 5,000 anonymous requests → +5,000 signed events (2.7 MB) in 2.4 s. **Reproduced** | `processPeerMessage` |
| 10 | Mesh links "verified" on weak evidence | **Open, Medium**: a link is shown if *either* side self-reports (unsigned HTTP), and "seen via gossip" is not a direct link | `meshEvidence`, `Mesh.Status` |
| 11 | Lock held during OPA call | **Open, Medium** | `credentials` holds `s.mu` across the HTTP call |
| 12 | Audit verification non-canonical | **Not reproduced**: independent re-verification of the exported JSON passed (20 and 5,020 events). Latent (Go map/number encoding) | probe run |
| 13 | Transitions bypass state machine | **Open**: expiry and equivocation write `Status` directly (VOTING → REVOKED has no legal path) | `refreshLocked`, `applyEvidenceLocked` |
| 14 | JWT clock skew | **Open, Low**: zero leeway (`iat > now` rejects); fails closed | `identity/jwt.go` |
| 15 | UNVERIFIED treated as OFFLINE | **Open, Medium**: a rejected identity proof is handled exactly like an outage | `applyEvidenceLocked` default branch |

**New findings beyond the list:**
- **N1 (Critical):** all default private keys are publicly derivable (D1, D2). Quorum forged; IAM tokens forged; audit chain forged.
- **N2 (Critical):** anonymous recovery-credential issuance. "Attestation" is the workload's self-reported digest, and that digest is published by `/api/state`. Reproduced.
- **N3 (High):** the audit chain detects tampering but not truncation (dropping the last 5 events still verifies). There are no external checkpoints, and the coordinator holds the key.
- **N4 (High):** the ledger accepts the coordinator's unsigned epoch status and revocation. Revocation is not independently verifiable.
- **N5 (High):** there is no operator authentication or RBAC on any `/api` route in default mode. Under mTLS, one `operator` certificate can call every operator route.
- **N6 (Medium):** the Rego files are unused or environment-dependent (D10).
- **N7 (Medium):** the IAM-compromise "detection" is purely the simulation toggle (`compromise-iam`, actor `attack-lab`). There is no real detection path.
- **N8 (Repository):** the demo seeds are in tracked files on a remote GitHub repository. `backend/THREAT_MODEL.md`, `SECURITY.md`, `docs/`, the patch files and the chaos/integration READMEs are **untracked**.

---

## 8. Decisions I need from you before Phase 2

1. **Default demo profile.** Should Compose become **mTLS + freshly generated per-peer keys** (keys created on first run, mounted only into their own container) and be the supported, tested demo?
   - Recommended: yes.
   - Consequence: the browser console then needs an **authenticated operator gateway** (human login → RBAC → mTLS to the coordinator), because browsers cannot use the services' mTLS directly.
2. **Peer-to-peer protocol scope.** Pick one:
   - **(a)** Keep coordinator collection but have peers **gossip and cross-check** each signed authorization, refusing a second epoch or a conflicting authorization while one is live.
   - **(b)** Let peers collect and verify the quorum themselves, with the coordinator only proposing.
   - Recommended: (a). It is smaller and testable; (b) is close to a consensus protocol.
3. **Independent approval.** Should peer votes require an **explicit approval** from a separate Recovery Approver identity, instead of signing automatically? This answers D6 and your RBAC requirement that an initiator cannot approve their own request.
4. **Real fault injection.** Should failure and partition scenarios use real `docker stop` / `docker network disconnect` (Compose) and real process kills (local), with the in-process flags kept only as clearly labelled lab tools?
5. **Local, resource-constrained profile.** The same nine processes with the same mTLS and generated keys, started by script, as the supported no-Docker mode for an 8 GB Windows laptop. This is recommended because Docker can't be verified in this environment.
6. **Durable state.** Persist peer vote records and the coordinator's epoch and audit state, so that restart behaviour can be specified and tested.

Nothing in §5 will be changed until you have reviewed this document and answered these questions.
