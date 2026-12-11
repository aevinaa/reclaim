# Security design

## Cryptography and key custody

Peers use distinct Ed25519 keys; SHA-256 hashes capsule bytes, message payloads, authorization objects, fingerprints, and audit links. Random identifiers and nonces use `crypto/rand`. JWTs use EdDSA and include issuer, SPIFFE-inspired subject, audience, times, JTI, incident/epoch/workload/capsule context, permissions, and key ID.

The coordinator creates an ephemeral issuer with `crypto/rand` when an incident is declared. The quorum authorization binds its public key. The private key is never serialized or logged and is dropped on burn or expiry. The long-lived recovery authority does not sign application requests.

Demo peer seeds in Compose are public test fixtures. Production must provision shares and keys through a secret manager or HSM and replace independently signed votes with audited FROST threshold signing. Never deploy these fixtures.

## Signed envelope validation order

Version and required fields; registered sender; trust status; timestamp window; payload hash; Ed25519 signature; nonce uniqueness; monotonic sequence; incident/epoch context; domain state transition. Rejection is explicit and audited.

## Credential verifier

Ledger - not the dashboard or payment service - verifies token signature, `nbf`/`exp`, audience, permission, issuer key, live epoch status, revocation, expiry, and presence of threshold authorization signatures. Burning an epoch invalidates otherwise unexpired tokens.

## Known limitations

Peer discovery and liveness use real libp2p hosts, Noise-encrypted connections, registered-key connection admission, mDNS/static bootstrap, GossipSub, application-level Ed25519 signatures, replay defense, and a fixed membership manifest. Local Compose still uses HTTP; the optional mTLS profile authenticates both service endpoints and authorizes callers by URI identity. The ledger enforces a local three-signature minimum, signed epoch fields, credential lifetime and issuer context. See [deployment configuration](docs/deployment.md) for file-mounted keys and transport setup.

Demo attestation evidence is not rooted in a container runtime socket or TPM. Audit and peer state remain process-local. HSM custody, FROST signing, certificate rotation/revocation and an authenticated browser gateway are not implemented. `PHOENIX_DEMO=false` refuses startup; mTLS is an integration capability and does not remove these production prerequisites.

Security issues should be reported privately to the project owner. Do not include credentials, private keys, or live exploit data in public reports.
