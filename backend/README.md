# PhoenixMesh

PhoenixMesh is a demonstrable emergency machine-trust recovery plane. It addresses a failure conventional backups do not: workloads and data can remain healthy while the identity authority that lets machines trust one another is unavailable or compromised.

PhoenixMesh does not restore the normal IAM. Five pre-registered peers witness known-good workload state and independently sign a 3-of-5 recovery authorization. That authorization binds a short-lived Recovery Epoch, an in-memory Ed25519 issuer, exact workloads/resources, and a maximum credential TTL. The ledger independently verifies the epoch and every recovery credential.

> This is a security-focused prototype, not a production-ready identity system. Demo peer secrets are intentionally local and public. See [SECURITY.md](SECURITY.md) and [THREAT_MODEL.md](THREAT_MODEL.md).

## Quick start

Requirements: Docker Desktop with Compose v2 and Make (optional).

```sh
make setup
make demo
```

Without Make:

```sh
docker compose up -d --build
```

Open <http://localhost:3000>. Coordinator, IAM, payment, ledger, peers, OPA, and Prometheus are exposed on ports `8080`, `8081`, `8082`, `8083`, `8101`-`8105`, `8181`, and `9090`.

Reset everything, including demo ledger data:

```sh
make reset
```

## What is real in the demo

- Normal IAM and recovery credentials are Ed25519-signed JWTs with genuine expiry and audience checks.
- Five independent processes hold distinct peer private seeds. The coordinator has only the public membership manifest.
- Peers run real libp2p hosts with Noise-encrypted connections, deterministic container bootstrap, mDNS discovery, and GossipSub. Signed heartbeats observed over that mesh drive the live topology.
- Each recovery vote comes from the selected peer process and is cryptographically verified; two votes cannot activate an epoch.
- The ephemeral issuer private key exists only in coordinator memory and is erased when the epoch burns or expires.
- Payment recovery requires the image digest and configuration hash from a quorum-witnessed Trust Capsule.
- Ledger verifies signature, audience, permission, epoch status, revocation, expiry, and threshold signature count independently.
- Attack controls execute isolated backend adversarial paths: a captured vote is replayed, an unknown Ed25519 peer attempts admission, workload evidence is altered, privilege policy is challenged, and a peer is partitioned from signing and mesh publication. Browser state is never the security source of truth.
- Audit records are append-only, hash-linked, and signed; verification detects historical mutation.

## Five-minute demo

Follow [DEMO.md](DEMO.md). The core judge moment is a successful payment using a recovery SPIFFE-style identity while Primary IAM remains `COMPROMISED`.

The **Trust & AI** view includes a working local Ollama analyst. The Windows launcher enables `llama3.2:3b` by default and checks that the model is installed. See [analyst setup and verification](docs/analyst.md) for startup, status meanings, and the full recovery smoke test.

## Architecture

```mermaid
flowchart LR
  UI[Operations dashboard] --> C[Coordinator]
  P[Payment API] -->|15s JWT| I[Normal IAM]
  P -->|Bearer identity| L[Ledger service]
  L --> DB[(PostgreSQL)]
  P -->|attestation + request| C
  C -->|solicit signed vote| A[Peer A]
  C --> B[Peer B]
  C --> D[Peer C]
  C --> E[Peer D]
  C --> F[Peer E]
  A <-->|Noise + GossipSub| B
  B <--> D
  D <--> E
  E <--> F
  C -->|epoch authorization| L
```

See [ARCHITECTURE.md](ARCHITECTURE.md), [docs/protocol.md](docs/protocol.md), and [docs/trust-capsule.md](docs/trust-capsule.md).

## Development

```sh
go test ./...
go vet ./...
cd dashboard && npm ci && npm run lint && npm run build
```

For Windows without Docker, run `powershell -ExecutionPolicy Bypass -File scripts/start-local.ps1`, then `powershell -ExecutionPolicy Bypass -File scripts/start-dashboard.ps1` in another terminal. The execution-policy override applies only to those processes. This binds services to loopback, uses backend ports 8200-8203 and 8211-8215, static peer mesh ports 8311-8315, and serves the dashboard on port 3000. Explicit bootstrap connects local peers without depending on multicast discovery. The local launcher uses an in-memory ledger and embedded permission checks. Use Compose for PostgreSQL and OPA. Do not start a second local stack while these ports are occupied.

Start Ollama first and install `llama3.2:3b` if needed. Use `start-local.ps1 -Restart` to rebuild and restart this workspace's backend, or `-WithoutAnalyst` to explicitly run without AI. Run `powershell -ExecutionPolicy Bypass -File scripts/verify-local.ps1 -ExerciseRecovery -RequireAnalyst` for the complete local demo check; it restores healthy state afterward.

## Limitations and future work

- The demo threshold mechanism is individually signed quorum votes behind the intended `ThresholdSigner` boundary, not FROST. Production requires audited FROST DKG/share custody.
- The default local demo uses HTTP RPC. An optional mTLS profile verifies service identities and route permissions; see [deployment configuration](docs/deployment.md). Production still requires certificate lifecycle management and an audited network policy.
- Demo attestation uses runtime-supplied image/config evidence. Production requires a trusted runtime agent, image digest lookup, Cosign/SBOM policy, and preferably hardware evidence.
- Per-peer durable event persistence, DHT/WAN discovery, OpenTelemetry export, X.509/SVID issuance, and cloud adapters remain production roadmap items. Local mDNS/static discovery, Prometheus-compatible coordinator metrics, and JSON logs are included.
- Demo keys and database password are public by design. Never reuse them.

Provisioned membership, file-mounted keys, and registered-key static mesh connectivity are available for integration testing. The remaining production prerequisites and configuration are tracked in [TASKS.md](TASKS.md) and [docs/deployment.md](docs/deployment.md).

Existing backup asks, "What data do we restore?" PhoenixMesh asks, "Who can machines trust while the primary authority itself is untrusted?"
