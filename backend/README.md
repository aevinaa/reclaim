# RECLAIM v2 backend

Go module `github.com/phoenixmesh/phoenixmesh` (Go **1.26.6**). Setup, running and the walkthrough are in the [repository README](../README.md); the design is in [docs/design/ARCHITECTURE_V2.md](../docs/design/ARCHITECTURE_V2.md).

```
cmd/phoenix      every service, selected by PHOENIX_MODE (peer, coordinator, ledger, gateway, payment, normal-iam)
cmd/reclaim      init · ea · sign · local · relay · fault · audit verify · healthcheck · version
internal/
  canon          canonical JSON (sorted keys, integers only, no HTML escaping)
  sig            Ed25519 with domain separation; key files with checked permissions
  pki            service and console CAs, mTLS 1.3 configs, certificate thumbprints
  wal            write-ahead log: len|sha256|record, fsync, torn-tail truncation, single-writer lock
  ea             EA-signed manifest, operator directory, trust config, capsules; rollback marks; RBAC table
  proto          every signed message type and the paste blocks used by `reclaim sign`
  verify         the shared verification rules (two-person rule, lifetimes, quorum counting, revocation sources)
  token          EdDSA JWTs with cnf.x5t#S256 certificate binding
  audit          hash-chained audit events, checkpoints, VALID/INVALID/UNVERIFIED verification
  httpx          mTLS server/client, per-route identity allow-lists (default deny), rate limiting, strict decoding
  policy         OPA (Rego v1) engine with bundle-hash pinning; deny on any error or timeout
  gossip         signed gossip envelopes, freshness and replay protection
  mesh           libp2p host: Noise, GossipSub, membership connection gater, no address advertising
  svc            common service start-up (identity, EA watcher, policy, clients)
  lifecycle      the incident/epoch state machine (every transition goes through it)
  assertion      gateway assertion verification for payment-api
  testenv        test-only key and document generator (never imported by runtime code)
services/        peer · coordinator · ledger · gateway · payment · normaliam
policy/          operator.rego · recovery.rego · peer.rego · workload.rego · policy_test.rego
migrations/      PostgreSQL schema for the ledger (Compose profile)
tests/system     Part B end-to-end driver (build tag `system`; local and Compose profiles)
tests/compose    Compose model checks (needs only the Docker CLI)
dashboard/       LEGACY v1 Next.js dashboard — not built or started by anything (see dashboard/LEGACY.md)
```

Build tags: `failpoints` (ledger fault injection, tests only), `lab` (the lab-only Byzantine peer), `system` (end-to-end driver). Release builds use none of them; `scripts/release-build.sh` checks the binaries for their markers.

```bash
go mod tidy                     # once, needs network (records the OPA go.sum entries)
go vet ./...
go test -race ./...
go test -race -tags lab ./services/peer
go test -race -tags failpoints -v -run 'TestFence|TestIdempotency' ./services/ledger
go test -v ./tests/compose
go test -tags system -timeout 40m -v ./tests/system
```
