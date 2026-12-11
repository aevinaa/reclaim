# Architecture

## Trust boundaries

The normal identity plane (Normal IAM) and recovery plane are deliberately separate. The coordinator orchestrates but does not possess peer signing keys. A pre-incident membership manifest binds peer IDs to Ed25519 public keys and roles. Discovery and liveness can make a peer visible; only membership plus a fresh valid signature makes it authoritative.

Each peer is a real libp2p host. Local mDNS and configured bootstrap establish Noise-encrypted connections restricted to registered keys; GossipSub distributes signed `PEER_HELLO` and `PEER_HEARTBEAT` envelopes. The dashboard topology is calculated from peer-reported, recently verified traffic. Coordinator RPC uses local HTTP by default or optional TLS 1.3 mutual authentication with service identity and route checks. Membership and application signing keys can be provisioned through files; see [deployment configuration](docs/deployment.md).

The demo uses independently signed quorum authorization. FROST requires a future protocol integration, DKG/share and nonce custody, and corresponding independent ledger verification; it is not currently a drop-in provider.

## Recovery data flow

```mermaid
sequenceDiagram
  participant O as Operator
  participant C as Coordinator
  participant A as Peer A
  participant B as Peer B
  participant D as Peer C
  participant P as Payment API
  participant L as Ledger
  O->>C: Declare incident
  C->>C: Create epoch ID + ephemeral issuer
  C->>A: Sign bound authorization hash
  A-->>C: Ed25519 vote envelope
  C->>B: Sign bound authorization hash
  B-->>C: Ed25519 vote envelope
  Note over C: 2/5: not authorized
  C->>D: Sign bound authorization hash
  D-->>C: Ed25519 vote envelope
  C->>C: 3/5 -> ACTIVE
  P->>C: image/config evidence + permissions
  C->>C: capsule + policy + epoch check
  C-->>P: 60-second recovery JWT
  P->>L: transaction + JWT
  L->>C: current epoch authorization
  L->>L: independently verify all claims
  L-->>P: accepted
```

Authorization signatures cover a canonical hash of epoch ID, incident ID, ephemeral issuer public key, expiry, trust snapshot hash, workload/resource allowlists, and maximum TTL. Votes for another incident, epoch, or authorization hash fail.

## Epoch state machine

```mermaid
stateDiagram-v2
  [*] --> PROPOSED
  PROPOSED --> VOTING
  VOTING --> AUTHORIZED: threshold reached
  AUTHORIZED --> ACTIVE
  ACTIVE --> DEGRADED: quorum lost
  DEGRADED --> ACTIVE: quorum restored
  ACTIVE --> REVOKING
  DEGRADED --> REVOKING
  REVOKING --> REVOKED
  VOTING --> EXPIRED
  ACTIVE --> EXPIRED
```

Illegal transitions, including `REVOKED -> ACTIVE`, are rejected. SAFE MODE does not lower the configured threshold and blocks privileged issuance.

## Components

| Component | Authority | Persistent state |
|---|---|---|
| Normal IAM | Normal 15-second JWT issuer | none in demo |
| Five peers | Separate Ed25519 witness/signer keys and libp2p hosts | process-local demo state |
| Coordinator | State machine, capsule evaluation, ephemeral issuance | signed in-memory audit chain |
| Payment API | Workload evidence and credential cache | none |
| Ledger | Independent identity/resource enforcement | PostgreSQL transactions |
| OPA | Executable policy bundle/reference contract | mounted Rego |
| Dashboard | Read/control client only | none |

## Repository map

`apps/` contains business-plane services. `phoenix/` contains security domain packages. `dashboard/` is the Next.js console. `policy/`, `infra/`, `scripts/`, `docs/`, and `tests/` contain operational artifacts. `cmd/phoenix` builds one hardened binary whose mode is selected per container.

## Failure behavior

- IAM unavailable: cached normal credentials continue only until cryptographic expiry; ledger then rejects them.
- Fewer than three valid votes: epoch remains VOTING.
- Unknown or quarantined peer: rejected regardless of network reachability.
- Quorum loss: SAFE MODE; no new privileged credentials.
- Epoch burn or expiry: issuer private key erased; ledger rejects tokens based on current epoch state even before token `exp`.
