# Threat model

## Protected assets

Recovery signing authority and peer membership; Trust Capsules and workload evidence; epoch issuer keys and machine identities; recovery policy; ledger resources; forensic audit integrity.

## Adversaries

- External/network attacker attempting injection, tampering, or replay.
- Compromised IAM administrator or unavailable IAM plane.
- Malicious/modified workload seeking an identity.
- Compromised recovery peer seeking unilateral activation.
- Replay attacker reusing a vote, nonce, or expired credential.
- Operator/dashboard compromise requesting excess privileges.

## Security assumptions

The guaranteed security boundary assumes fewer than the configured threshold of authorized recovery signers are compromised. For 3-of-5, compromise of three authorized signers is outside the guarantee. PhoenixMesh is not impossible to compromise and does not claim Byzantine safety after threshold compromise.

We also assume Ed25519/SHA-256 remain secure, host randomness works, clocks are close enough for the configured freshness window, and the ledger obtains authentic epoch state. Production must mutually authenticate and encrypt coordinator/peer/resource channels; the isolated Compose transport is not that production control.

## Controls and residual risk

| Threat | Control | Residual risk |
|---|---|---|
| One malicious peer | Fixed membership, independent signatures, 3-of-5 | Three compromised signers can authorize |
| Unknown peer | Public-key allowlist before role evaluation | Membership distribution compromise |
| Replay/stale vote | Signed nonce, message ID, sequence, timestamp window, incident/epoch binding | Clock failure can deny availability |
| Modified workload | Capsule image/config equality and nonce-based protocol boundary | Demo evidence source is not hardware rooted |
| Stolen emergency JWT | 60s TTL, audience/permission/capsule claims, live epoch revocation | Usable until expiry unless epoch burns |
| Coordinator compromise | Cannot meet quorum without peers; ledger independently checks | Demo coordinator holds active ephemeral issuer |
| Audit mutation | Hash linkage plus Ed25519 signature | In-memory log can be deleted wholesale |
| Quorum loss | Fixed threshold and SAFE MODE | Recovery availability is intentionally lost |

Availability never silently downgrades authentication. A failure to establish trusted quorum is a visible SAFE MODE condition.

