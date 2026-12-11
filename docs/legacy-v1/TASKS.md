# PhoenixMesh delivery checklist

- [x] Architecture, trust boundaries, threat model, and protocol contracts
- [x] Canonical capsules, Ed25519 signatures, replay defense, quorum, epoch state machine
- [x] Normal IAM, payment API, ledger, short-lived JWTs, genuine authentication failure
- [x] Five independent signer processes and cryptographic 3-of-5 voting
- [x] Noise-encrypted libp2p hosts, mDNS/static discovery, GossipSub, and live verified topology
- [x] Ephemeral recovery issuer, attestation, recovery JWT, independent ledger verification
- [x] Rogue/replay/tamper/privilege controls, safe mode, hash-linked audit log
- [x] Live operations dashboard and backend-driven event stream
- [x] Compose topology, reset/demo scripts, unit and end-to-end test harness
- [x] Optional TLS 1.3 mutual authentication, pinned service identities, and route authorization
- [x] Provisioned membership and file-mounted peer, IAM, and audit keys; random key bundle generator
- [x] Registered-key mesh connection admission, strict static bootstrap, advertised addresses, optional mDNS
- [x] Ledger-local 3-of-5 enforcement and signed epoch/credential context and lifetime checks
- [x] mTLS recovery integration test with fresh keys, plus negative authorization tests
- [x] Local Ollama analyst enabled by launcher, with model preflight and working signed-equivocation controls
- [x] Analyst output validation, evidence freshness handling, failure reporting, and independent-policy tests
- [x] Dashboard analyst status/output checks and repeatable full local demo verification script
- [ ] Audited production FROST DKG/signing and persistent one-use nonce custody
- [ ] Hardware-rooted workload attestation with enrolled hardware trust roots and freshness verification
- [ ] Production secret manager/HSM integration, certificate rotation, and durable recovery/audit state
- [ ] WAN-scale discovery/NAT traversal and deployment network policy validation

The remaining production items need deployment infrastructure and provider decisions. See [deployment prerequisites](docs/deployment.md). `PHOENIX_DEMO=false` fails at startup until those requirements are implemented; enabling mTLS alone does not make the prototype production-ready.

## Latest validation — 2026-09-06

- Go tests, `go vet`, and backend build passed. Dashboard type checking and production build passed.
- The mTLS integration test verified normal payment, IAM failure, 2-of-5 denial, 3-of-5 recovery, and epoch burn with newly generated keys.
- Race-detector execution was blocked by the installed compiler: `cc1.exe: sorry, unimplemented: 64-bit mode not compiled in`. A compatible 64-bit C compiler is still needed for that check.
- The Windows local launcher now uses explicit loopback bootstrap on ports 8311-8315. Live verification showed five verified peers, ten mesh links, a known-good capsule, successful payment, and dashboard HTTP 200 at `http://127.0.0.1:3000`.
- Next production work requires the deployment target, secret manager/HSM, attestation provider, and threshold-signing implementation decisions listed in the deployment document. No production infrastructure has been configured.

## Analyst and full local demo verification — 2026-09-06

- Real `llama3.2:3b` inference passed for all five peers; the final running state is `READY`, with five current assessments and approximately 16-second inference on this machine.
- `scripts/verify-local.ps1 -ExerciseRecovery -RequireAnalyst` passed the complete live flow, including the model's explanation of real signed equivocation, then restored healthy IAM, all five peers, ten mesh links and automatic recovery.
- The Go suite and vet passed with the analyst validation/freshness tests. Dashboard type checking, production build, analyst status/escaping tests, and live-data component rendering passed.
- `docker compose config --quiet` passed. Container runtime verification is still unavailable because the Docker daemon is not running; the working Windows demo uses the documented embedded policy and in-memory ledger.
- Browser automation exposed no available browser, so component output and HTTP were verified without claiming visual/browser interaction coverage. The earlier 64-bit C compiler limitation still blocks race-detector execution.
- Setup, operation, and repeatable verification are documented in [docs/analyst.md](docs/analyst.md).
