# RECLAIM v2

**Recovering trust when the central identity system can no longer be trusted.**

When the normal IAM signing key is stolen, every token it signs looks valid. RECLAIM lets a small team:

1. stop trusting that key at the ledger (a Security Analyst's signed `ISSUER_COMPROMISE`),
2. declare a recovery incident (one operator) and approve it (a *different* operator), each with a signature made offline by `reclaim sign`,
3. have **five independent peers** check everything themselves and vote, so that a time-limited **Recovery Epoch** exists only with **3 of 5** peer signatures,
4. let one workload (`payment-api`) obtain a short-lived, certificate-bound recovery credential that the ledger re-verifies on every request, and
5. revoke that epoch again, with the ledger telling the operator exactly from which transaction on the revocation holds.

Every step is recorded in a signed, hash-chained audit log whose checkpoints are countersigned by the peers.

What RECLAIM does **not** claim is listed in [SECURITY.md](SECURITY.md). In short: there is no hardware attestation, revocation is eventual (shown as `PENDING` until it holds), it is not retroactive, and there is a single coordinator, gateway and ledger.

> **Project status (11 Dec 2026).** The current implementation has been built and run locally on Windows and with Docker Compose. The recovery demonstration was manually exercised: issuer distrust, incident declaration, independent operator approval, peer quorum, Recovery Epoch activation, and a payment transaction using the recovery credential. This is a prototype, not a production deployment. Automated test coverage and the limitations documented in [SECURITY.md](SECURITY.md) and [docs/COMPLETION_REPORT.md](docs/COMPLETION_REPORT.md) should be reviewed before relying on it outside a controlled demo. The experimental frontend redesign is not part of this repository version.

---

## Contents

- [Architecture in one page](#architecture-in-one-page)
- [Prerequisites](#prerequisites)
- [First-time setup (both profiles)](#first-time-setup)
- [Local profile — Windows](#local-profile--windows)
- [Local profile — Linux and macOS](#local-profile--linux-and-macos)
- [Docker Compose profile](#docker-compose-profile)
- [Walkthrough: the full recovery scenario](#walkthrough)
- [Real faults](#real-faults)
- [Running the tests](#running-the-tests)
- [Repository layout](#repository-layout)
- [Documentation](#documentation)

---

## Architecture in one page

```
 operators' machines                         this machine (local profile) or Docker (Compose profile)
┌──────────────────────┐   paste blocks   ┌──────────────────────────────────────────────────────────────────┐
│ reclaim sign         │◀───────────────▶│ browser ──HTTPS──▶ gateway :8443 (sessions, CSRF, RBAC precheck)  │
│ (no network; key     │   by hand        │                       │ mTLS + signed, role-free assertion       │
│  encrypted at rest)  │                  │                       ▼                                          │
└──────────────────────┘                  │                 coordinator :9100 ──mTLS──▶ peer-1 … peer-5      │
                                          │  (state machine, audit,   │                (libp2p Noise +       │
 Enrollment Authority (offline key)      │   vote collection)        │                 GossipSub mesh)      │
  signs: manifest, operator directory,    │                           ▼                       ▲              │
  trust config, trust capsules            │ payment-api :9500 ──mTLS──▶ ledger :9400 ─nonce-bound status─┘   │
                                          │      ▲ (recovery credential)      (trust fence, WAL/PostgreSQL) │
                                          │ normal-iam :9600 (the key that gets stolen)                      │
                                          └──────────────────────────────────────────────────────────────────┘
```

- **One binary, `phoenix`, runs every service** (selected by `PHOENIX_MODE`). **`reclaim`** is the tooling: `init`, `ea`, `sign`, `local`, `fault`, `audit`.
- **Every service port is mTLS (TLS 1.3, client certificate required)**; identities come from certificates issued by `reclaim init`. The only non-mTLS port is the console (`https://127.0.0.1:8443`).
- **Authorization truth never lives in the browser or the gateway.** The gateway checks the session and forwards a signed assertion that carries *no roles*; the coordinator, peers, ledger and payment-api each look the operator up in their own copy of the EA-signed directory and evaluate their own OPA policy. Anything unknown is denied.
- **Peers decide independently.** Each peer verifies both operator signatures, roles, the two-person rule, the trust capsule it witnessed, policy and conflicts before it signs a vote, and fsyncs the vote before releasing it.
- **The ledger trusts nothing it hasn't checked**: the three vote signatures, the declaration and approval, issuer trust, scope, the certificate binding of the token, and three fresh nonce-bound status statements from distinct peers, all inside a trust fence that also orders revocations.

The design and its reasoning are in [docs/design/ARCHITECTURE_V2.md](docs/design/ARCHITECTURE_V2.md); the threats and residual risks in [docs/design/THREAT_MODEL_V2.md](docs/design/THREAT_MODEL_V2.md).

**Ports (local profile):** gateway 8443 · coordinator 9100 · peers 9201–9205 (HTTP) and 9301–9305 (libp2p) · ledger 9400 · payment-api 9500 · normal-iam 9600 · relay control 20999 · relay links 21000–22100 (loopback only). In Compose only `127.0.0.1:8443` is published.

---

## Prerequisites

| Tool | Version | Needed for |
|---|---|---|
| **Go** | Use the version/toolchain declared in `backend/go.mod` | building `phoenix` and `reclaim` |
| **Node.js** | 22 LTS or a compatible newer LTS release (with npm) | building the console |
| **Git** | any recent | cloning |
| Network access to `proxy.golang.org` and `sum.golang.org` | **once**, for `go mod tidy` / `go mod download` | Go modules (libp2p v0.49.0, OPA v1.4.2, pgx v5.9.2, …) |
| Docker Engine ≥ 26 with Compose ≥ 2.27 | optional | the Compose profile only (volume `subpath` mounts) |
| OpenSSH client (`ssh-keygen`) | optional | verifying a signed release |
| Ollama | optional | the advisory analyst (never a decision input) |

**Memory:** the local profile runs 10 small processes plus a relay; it is designed for an 8 GB laptop (target 30–60 MB per process). Measure it on your machine (checklist Y3) with Task Manager or `ps`.

**Go modules.** From `backend/`, run `go mod tidy` if dependencies or `go.sum` need to be refreshed. Commit the resulting `go.sum` whenever it changes; do not remove it from version control.

---

## First-time setup

Initialisation creates every key with `crypto/rand`, the two certificate authorities (services and console), the first EA-signed documents (membership manifest v1, operator directory v1, trust config v1) and a `payment-config.json`. **It refuses to run twice into the same directory.**

Three people (or, for a single-laptop trial, three separate key directories) take the operator roles:

| Operator | Role | Can |
|---|---|---|
| alice | RecoveryOperator | declare incidents, request recovery, revoke epochs, run the payment test |
| bob | RecoveryApprover | approve or reject a recovery (never his own) |
| carol | SecurityAnalyst | declare an IAM issuer compromised, run lab scenarios |
| dave *(optional)* | Auditor | read and verify the audit chain; no signing key |

A directory that gives one person both Operator and Approver is rejected (rule R2). The full RBAC matrix is in [docs/OPERATOR_GUIDE.md](docs/OPERATOR_GUIDE.md).

**Each operator creates their signing key on their own machine** (the passphrase never leaves it, and the tool never touches the network):

```
reclaim sign init --id alice                       # Linux/macOS: key in ~/.reclaim/operator.key
reclaim.exe sign init --id alice                   # Windows:     key in %USERPROFILE%\.reclaim\operator.key
```

It prints only the **public key** and its fingerprint. The operator sends the public key to the EA holder and reads the fingerprint out by phone. On a single laptop, give each operator their own directory: `--home .reclaim-alice`, `--home .reclaim-bob`, `--home .reclaim-carol` (and pass the same `--home` when signing).

The **EA holder** then enrols everyone (each command prompts for that operator's console login password) and registers the payment-api workload as a trust capsule. The exact commands per profile are below.

> **After enrolment, move `deploy/secrets/ea/ea.key` offline** (USB stick, password manager). No service ever reads it; every later `reclaim ea …` command takes `--ea-key <path>`. The two CA keys in `deploy/secrets/ca/` are only needed to issue new certificates (for example for a replacement peer): move them offline too.

---

## Local profile — Windows

Tested target: Windows 10/11, PowerShell 5.1 or 7. Everything runs as your user, on loopback only. (Residual risk RR16: all services share one OS user, so isolation is weaker than with containers; each service still reads only its own secrets directory. See [docs/WINDOWS.md](docs/WINDOWS.md).)

**1. Install** Go 1.26.6 (`https://go.dev/dl/`, the `.msi`), Node.js 22 LTS, and Git. Open a **new** PowerShell window and check:

```powershell
go version          # confirm the version required by backend/go.mod
node --version      # v22.x or compatible newer LTS
```

**2. Get the code and build** (from the repository root):

```powershell
git clone <your-repo-url> reclaim
cd reclaim
cd backend
go mod tidy                      # once: records go.sum entries (needs network)
go build -o ..\bin\ .\cmd\phoenix .\cmd\reclaim
cd ..\frontend
npm ci
npm run build
cd ..
```

**3. Initialise** (creates `deploy\`; refuses if it exists):

```powershell
.\bin\reclaim.exe init --dir deploy --policy backend\policy
```

On Windows, `reclaim` restricts each private file's ACL to your user and checks it on every start (a file that others can read is refused).

**4. Operator keys** (one PowerShell window per operator on a single laptop):

```powershell
.\bin\reclaim.exe sign init --id alice --home .reclaim-alice
.\bin\reclaim.exe sign init --id bob   --home .reclaim-bob
.\bin\reclaim.exe sign init --id carol --home .reclaim-carol
```

**5. Enrol** (paste each printed public key; you are asked for a login password):

```powershell
.\bin\reclaim.exe ea enroll-operator --dir deploy --id alice --name "Alice" --roles RecoveryOperator --key <alice-public-key>
.\bin\reclaim.exe ea enroll-operator --dir deploy --id bob   --name "Bob"   --roles RecoveryApprover --key <bob-public-key>
.\bin\reclaim.exe ea enroll-operator --dir deploy --id carol --name "Carol" --roles SecurityAnalyst  --key <carol-public-key>
.\bin\reclaim.exe ea enroll-operator --dir deploy --id dave  --name "Dave"  --roles Auditor
.\bin\reclaim.exe ea capsule create  --dir deploy --binary bin\phoenix.exe --config deploy\public\payment-config.json
```

The capsule records the SHA-256 of `bin\phoenix.exe`. **If you rebuild `phoenix`, create a new capsule** (or payment-api's evidence no longer matches and recovery credentials are refused — that is the tamper check working).

**6. Start** (10 processes + relay; add `-Lab` for labelled simulations):

```powershell
powershell -ExecutionPolicy Bypass -File scripts\start-local.ps1
# or directly:
.\bin\reclaim.exe local up --dir deploy --bin bin\phoenix.exe --policy backend\policy --console frontend\dist
```

Open **https://127.0.0.1:8443**. The console certificate comes from your own console CA (`deploy\public\console-ca.crt`); either import it into *Trusted Root Certification Authorities* for the current user (`certmgr.msc`) or accept the browser warning for this one address.

**Status and logs:** `.\bin\reclaim.exe local status --dir deploy` · logs in `deploy\logs\<service>.log` · stop with `powershell -File scripts\stop-local.ps1` (or `reclaim local down --dir deploy`).

**Windows Firewall** may ask about `phoenix.exe` the first time: everything listens on `127.0.0.1` only, so you can deny access for public and private networks.

---

## Local profile — Linux and macOS

```bash
git clone <your-repo-url> reclaim && cd reclaim
(cd backend && go mod tidy && go build -o ../bin/ ./cmd/phoenix ./cmd/reclaim)
(cd frontend && npm ci && npm run build)

./bin/reclaim init --dir deploy --policy backend/policy

./bin/reclaim sign init --id alice --home .reclaim-alice     # each operator, ideally on their own machine
./bin/reclaim sign init --id bob   --home .reclaim-bob
./bin/reclaim sign init --id carol --home .reclaim-carol

./bin/reclaim ea enroll-operator --dir deploy --id alice --name Alice --roles RecoveryOperator --key <alice-pub>
./bin/reclaim ea enroll-operator --dir deploy --id bob   --name Bob   --roles RecoveryApprover --key <bob-pub>
./bin/reclaim ea enroll-operator --dir deploy --id carol --name Carol --roles SecurityAnalyst  --key <carol-pub>
./bin/reclaim ea enroll-operator --dir deploy --id dave  --name Dave  --roles Auditor
./bin/reclaim ea capsule create  --dir deploy --binary bin/phoenix --config deploy/public/payment-config.json

scripts/start-local.sh            # or: scripts/start-local.sh --lab
```

Private files are created `0600` and checked on every start. Stop with `scripts/stop-local.sh`.

---

## Docker Compose profile

Requires Docker Engine ≥ 26 and Compose ≥ 2.27 (per-service `subpath` mounts of the init volume). The image is distroless and runs as uid 65532 with a read-only root filesystem.

```bash
cp .env.example .env                       # then set LEDGER_DB_PASSWORD to a long random value
docker compose build                       # runs `go mod tidy` inside the build stage

# once: keys, certificates and EA documents into the reclaim-deploy volume (the tools container has no network)
docker compose run --rm tools init --dir /deploy --policy /app/policy

# operators create keys on their own machines with a reclaim binary (see "First-time setup"), then:
docker compose run --rm -it tools ea enroll-operator --dir /deploy --id alice --name Alice --roles RecoveryOperator --key <alice-pub>
docker compose run --rm -it tools ea enroll-operator --dir /deploy --id bob   --name Bob   --roles RecoveryApprover --key <bob-pub>
docker compose run --rm -it tools ea enroll-operator --dir /deploy --id carol --name Carol --roles SecurityAnalyst  --key <carol-pub>
docker compose run --rm -it tools ea enroll-operator --dir /deploy --id dave  --name Dave  --roles Auditor
docker compose run --rm tools ea capsule create --dir /deploy --binary /usr/local/bin/phoenix --config /deploy/public/payment-config.json

docker compose up -d --wait                # RECLAIM_LAB_MODE=true docker compose up -d --wait   for lab mode
```

On Windows (Docker Desktop) the same commands work in PowerShell; use `copy .env.example .env` and `$env:RECLAIM_LAB_MODE="true"` for lab mode.

- Console: **https://127.0.0.1:8443**. Copy the console CA out with `docker cp reclaim-gateway:/public/console-ca.crt .`
- Operators need a copy of the EA public documents for `reclaim sign --public`: `docker cp reclaim-gateway:/public ./reclaim-public`
- Each service mounts **only its own** `secrets/<id>` directory, the public documents read-only, and its own state volume. Peers are only on the `reclaim-mesh` network; only the gateway publishes a port, on loopback.
- **Move the EA key out of the volume when enrolment is done.** Until then it sits in the `reclaim-deploy` volume, which only the network-less tools container mounts:
  ```bash
  docker compose run --rm tools ea show --dir /deploy                                   # confirm the documents first
  docker run --rm -v reclaim-deploy:/d -v "$PWD":/out busybox cp /d/secrets/ea/ea.key /out/ea.key
  docker run --rm -v reclaim-deploy:/d busybox rm /d/secrets/ea/ea.key                  # then store ./ea.key offline
  ```
  For a later EA change, copy it back the same way (`busybox sh -c 'cp /out/ea.key /d/secrets/ea/ea.key && chown 65532:65532 /d/secrets/ea/ea.key && chmod 600 /d/secrets/ea/ea.key'`), run the `tools ea …` command, and remove it again.
- Monitoring: `docker compose --profile monitoring up -d prometheus` (scrapes over mTLS as identity `monitor`; nothing is published to the host).
- Lab-only Byzantine peer: `docker compose build --build-arg RECLAIM_BUILD_TAGS=lab` (never for real use).
- Stop: `docker compose down` (state is kept in volumes). `docker compose down -v` **deletes all keys and state**.

---

## Before committing or sharing the repository

- Commit source code, documentation, scripts, `go.mod`, `go.sum`, frontend lockfiles, and `.env.example`.
- Never commit `.env`, private signing keys, CA private keys, generated deployment directories (`deploy/`, `deploy.final/`), local operator key homes (`.reclaim-*`), Docker-generated public/runtime folders, database files, or built binaries.
- Keep your existing local deployment and Docker volumes intact when updating the source checkout. A fresh clone does **not** contain your enrolled operators, keys, certificates, or running deployment state; initialise a separate demo deployment only when you intentionally want a fresh environment.
- The `.gitignore` covers common local secrets and generated files, but always inspect `git status` before staging and review staged files before pushing.

---

## Walkthrough

This is Part B of the acceptance checklist, by hand. `tests/system` automates exactly these steps.

1. **Log in** as alice, bob, carol (each in their own browser profile or private window). An anonymous request to `/api/v2/…` gets 401; 10 wrong passwords lock that account (and that client address) for 15 minutes.
2. **Peer Network** shows 5/5 peers live, each with links confirmed by *both* ends' signed gossip.
3. **The threat is real** — steal the normal-IAM key and pay with a self-minted token:
   `reclaim fault steal-iam-key --dir deploy` (Compose: `reclaim fault steal-iam-key --docker`) → **ACCEPTED** by the ledger.
4. **Issuer compromise** — carol, *Incidents → Normal-IAM issuer trust → Declare compromised*. The console shows a `RECLAIM-SIGN-REQUEST-v2:` block. carol runs
   `reclaim sign sign --home .reclaim-carol --public deploy/public`, pastes the block, checks every field and the short code, types the confirmation word and her passphrase, and pastes the returned `RECLAIM-SIGNATURE-v2:` block back. Status goes `DISTRUST PENDING` → `DISTRUSTED (EFFECTIVE AT LEDGER)` with the ledger's receipt. Step 3 now prints **REJECTED**, whatever the token's issue time.
5. **Declare** — alice, *Incidents → Declare an incident*, with *Request recovery*; sign as above.
6. **Approve** — alice cannot (the approve request is refused: two-person rule R1). bob approves in his own session after confirming the 6-character short code with alice.
7. **Quorum** — automatic. *Recovery* shows each peer's vote as it verifies independently; the epoch becomes `AUTHORIZED` → `ACTIVE` with the distinct signers listed.
8. **Payment test** — alice, *Recovery → Payment test*. payment-api obtains a 120-second, certificate-bound recovery credential; the ledger re-verifies everything, asks three peers for nonce-bound status and commits. The ledger's real answer (`txn_seq`) is shown unchanged.
9. **Revoke** — alice, *Recovery → Revoke*, signed with `reclaim sign`. Status: `PENDING` → `EFFECTIVE AT LEDGER` (receipt with `fence_txn_seq`: every recovery transaction committed before it has a lower number; none commits after) → `EFFECTIVE (3-peer commit)` → `EFFECTIVE, BYZANTINE-TOLERANT`.
10. **Audit** — dave, *Security → Verify chain* → VALID with the anchored checkpoint. *Export* and verify outside the coordinator: `reclaim audit verify export.json --dir deploy`. Remove one event from a copy of the export → INVALID (exit code 3).
11. **Failures** — see below. With 4 peers a new recovery still authorizes; with 2 reachable peers the console shows SAFE MODE and nothing authorizes.
12. **Restart** — stop everything and start again: incidents, terminal epochs, revocations with receipts, issuer distrust and the audit chain all reload; verify → VALID.

The operator-side details (what `reclaim sign` shows, what to check, what to refuse) are in [docs/OPERATOR_GUIDE.md](docs/OPERATOR_GUIDE.md). A guided demo with lab mode is in [docs/DEMO.md](docs/DEMO.md).

---

## Real faults

These act on real processes, containers and network links. The console never triggers them (the gateway has no process or Docker control).

| Fault | Local profile | Compose |
|---|---|---|
| Kill / start / restart a service | `reclaim fault kill peer-3 --dir deploy` · `fault start peer-3 --dir deploy` | `reclaim fault kill peer-3 --docker` |
| Partition peers 4 and 5 from everyone else | `reclaim fault partition peer-4,peer-5 --dir deploy` (relay links cut) | `reclaim fault partition peer-4,peer-5 --docker` (network disconnect) |
| Heal | `reclaim fault heal --dir deploy` | `reclaim fault heal --docker` |
| Steal the normal-IAM key and pay | `reclaim fault steal-iam-key --dir deploy` | `reclaim fault steal-iam-key --docker` |
| Byzantine peer (lab build only) | `RECLAIM_BUILD_TAGS=lab` build, `--lab`, then `reclaim fault byzantine peer-2 --dir deploy` | lab image, Lab page → *byzantine-equivocation* |

Lab mode (`--lab` / `RECLAIM_LAB_MODE=true`) adds eight **labelled** simulations on the Lab page. Every effect is marked `SIMULATED` in state, audit and API, a banner is always visible, and lab routes return 404 when lab mode is off. Do not run lab mode where it matters (RR13).

---

## Running the tests

All commands from `backend/` unless stated. Results from this development environment are in [docs/COMPLETION_REPORT.md](docs/COMPLETION_REPORT.md); only what is listed there as executed was executed.

| Suite | Command | Needs |
|---|---|---|
| Unit + component, race detector | `go test -race ./...` | Go 1.26.6, modules |
| Lab-build peer tests (Byzantine) | `go test -race -tags lab ./services/peer` | — |
| Commit-fence failpoints, 50 seeds | `go test -race -tags failpoints -v -run 'TestFence\|TestIdempotency' ./services/ledger` | — |
| Rego policies | `go test ./internal/policy` and `opa test -v policy` | `opa` 1.4.2 for the second |
| Compose model (networks, secrets, health checks) | `go test -v ./tests/compose` | Docker CLI (no daemon) |
| **Part B scenario, local profile** | `go test -tags system -timeout 40m -v ./tests/system` (run from `backend/`; build the console first) | free ports listed above |
| **Part B scenario, Compose** | `RECLAIM_E2E_PROFILE=compose LEDGER_DB_PASSWORD=<random> go test -tags system -timeout 50m -v ./tests/system` | Docker; image built; no existing `reclaim-deploy` volume |
| Console unit tests, lint, fixture check | in `frontend/`: `npm test`, `npm run lint`, `npm run check:fixtures` | Node 22 |
| Console end-to-end (Playwright) | in `frontend/`: see [frontend/tests/e2e/README.md](frontend/tests/e2e/README.md) | running local profile |

Windows PowerShell equivalent of the Compose run: `$env:RECLAIM_E2E_PROFILE="compose"; $env:LEDGER_DB_PASSWORD="<random>"; go test -tags system -timeout 50m -v ./tests/system`.

The scenario driver writes its evidence (run log, audit exports, ledger transaction list) to `$RECLAIM_E2E_EVIDENCE`. The CI workflow [.github/workflows/ci.yml](.github/workflows/ci.yml) runs every suite on Linux, Windows and macOS, and uploads that evidence.

---

## Repository layout

```
backend/
  cmd/phoenix/            the single service binary (PHOENIX_MODE=peer|coordinator|ledger|gateway|payment|normal-iam)
  cmd/reclaim/            tooling: init, ea, sign, local, relay, fault, audit, healthcheck
  internal/               canon, sig, pki, wal, ea, proto, verify, token, audit, httpx, policy, gossip, mesh, svc, lifecycle, assertion
  services/               peer, coordinator, ledger, gateway, payment, normaliam
  policy/                 OPA (Rego v1): operator, recovery, peer, workload + tests
  migrations/             PostgreSQL schema for the ledger
  tests/system/           Part B end-to-end driver (local + Compose)
  tests/compose/          Compose model checks
  dashboard/              LEGACY v1 Next.js dashboard — not built or started (see its LEGACY.md)
frontend/                 operator console (React 19, Vite, Tailwind 4) served by the gateway
docker-compose.yml, Dockerfile, .env.example
deploy-config/prometheus/ Prometheus scrape config (mTLS)
scripts/                  start/stop (sh, ps1), secret scan, release build/sign/verify
docs/                     design documents, operator guide, release, Windows notes, completion report
docs/legacy-v1/           the v1 documentation, kept for reference; it does NOT describe this code
```

---

## Documentation

| Document | Contents |
|---|---|
| [SECURITY.md](SECURITY.md) | security model, guarantees, every residual risk (RR1–RR17), what is out of scope, reporting |
| [docs/OPERATOR_GUIDE.md](docs/OPERATOR_GUIDE.md) | roles, `reclaim sign`, what to check before signing, lockout, key rotation |
| [docs/WINDOWS.md](docs/WINDOWS.md) | Windows specifics: ACLs, firewall, certificates, troubleshooting |
| [docs/DEMO.md](docs/DEMO.md) | a guided demonstration, including lab mode |
| [docs/API.md](docs/API.md) | the gateway API used by the console |
| [docs/RELEASE.md](docs/RELEASE.md) | reproducible builds, signing, verifying a release |
| [docs/COMPLETION_REPORT.md](docs/COMPLETION_REPORT.md) | every checklist item: IMPLEMENTED / TESTED / NOT EXECUTED, test report, limitations |
| [docs/design/](docs/design/) | ARCHITECTURE_V2 (rev 3), THREAT_MODEL_V2 (rev 3), ACCEPTANCE_CHECKLIST, the review that led to v2 |

**Release key fingerprint:** not yet created. The maintainer creates it as described in [docs/RELEASE.md](docs/RELEASE.md), commits `RELEASE_KEY.pub`, and records its fingerprint here and in the EA trust config (`reclaim ea set-release-key`). Until then there is no signed release, and you build from source as above (RR11).
