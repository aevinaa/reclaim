# Authenticated prototype deployment

The default Compose and Windows launchers still run the local HTTP demo. The backend also supports opt-in mutual TLS and provisioned keys. This is an integration profile, not a production release. `PHOENIX_DEMO=false` deliberately refuses startup while the production prerequisites below remain open.

## Keys and membership

Create a new random Ed25519 bundle with `go run ./tools/keygen -out secrets`. The destination must not exist. The command writes seven private `.seed` files, their public `.pub` files, `membership.json`, and `mesh-peer-ids.json`. Private values are not printed; an existing bundle is never overwritten. `-demo` explicitly prints the original public test fixtures.

Provision only each service's own private files to that service. The coordinator and ledger need the public membership, never peer private keys. Set restrictive filesystem ACLs when distributing files; Go's Unix mode bits do not configure Windows ACLs. These are file-loaded software keys, not HSM keys or FROST shares. A secret manager may mount these files, but provider-specific enrollment and rotation are not implemented. The generated bundle is for an isolated integration environment; a production key ceremony must generate and hold private material within its approved trust boundaries.

`PHOENIX_MEMBERSHIP_FILE` is a version-1 JSON manifest with exactly five unique public keys and IDs `peer-1` through `peer-5`. Each `peers` entry has `id`, `label`, and unpadded base64url `public_key`. Unknown fields, duplicate IDs/keys, missing peers, malformed keys, and trailing JSON fail startup. Membership is provisioned before an incident and is never taken from discovery traffic.

| Service mode | Required key files in mTLS mode |
|---|---|
| `coordinator` | `PHOENIX_MEMBERSHIP_FILE`, `AUDIT_PRIVATE_SEED_FILE` |
| `peer` | `PHOENIX_MEMBERSHIP_FILE`, `PEER_PRIVATE_SEED_FILE` |
| `normal-iam` | `NORMAL_IAM_PRIVATE_SEED_FILE` |
| `ledger` | `PHOENIX_MEMBERSHIP_FILE`, `NORMAL_IAM_PUBLIC_KEY_FILE` |
| `payment` | No application signing key |

Private seed files contain exactly one unpadded base64url Ed25519 seed, with optional surrounding whitespace. Public key files use the same encoding. For local HTTP only, the original `PEER_PRIVATE_SEED_B64` variable remains supported. Supplying both peer seed sources is rejected. A peer's key must match its public membership entry.

## Service certificates

For every backend process, set:

```text
PHOENIX_DEMO=true
PHOENIX_TLS_MODE=mtls
PHOENIX_TLS_CERT_FILE=<service certificate PEM chain>
PHOENIX_TLS_KEY_FILE=<service private key PEM>
PHOENIX_TLS_CA_FILE=<dedicated service CA bundle PEM>
PHOENIX_QUORUM=3
```

Issue a distinct leaf certificate for each service. It must have both client-auth and server-auth EKUs, a DNS/IP SAN matching its service URL, and exactly one URI SAN: `spiffe://phoenix.local/service/<identity>`. Identities are `coordinator`, `normal-iam`, `payment-api`, `ledger-service`, and `peer-1` through `peer-5`. Operators use `operator`, monitoring uses `monitor`, and an OPA TLS endpoint uses `opa`. This URI convention is not a SPIFFE Workload API or certificate-rotation implementation.

Clients enforce normal CA/hostname/expiry validation plus the expected URI identity for each configured HTTPS origin. Servers require verified client certificates and enforce route permissions. Peer certificates can submit heartbeats; only the payment service can request credentials; only the ledger can fetch live epoch authorization. Operator controls and monitoring are separate identities. A CA-issued certificate with an unknown identity gets no access.

Set all outgoing service URLs explicitly to HTTPS: `IAM_URL`, `PAYMENT_URL`, `COORDINATOR_URL`, `LEDGER_URL`, and `PEER_1_URL` through `PEER_5_URL`, as applicable to each mode. For policy checks, use `OPA_URL=embedded` or provision an HTTPS OPA endpoint with the `opa` identity. The bundled OPA container has no TLS endpoint configured. Plaintext origins, redirects, ambient HTTP proxies, and unconfigured request destinations are rejected by the mTLS service client. Incomplete or invalid TLS files never trigger an HTTP fallback.

For example, a peer needs `PHOENIX_MODE=peer`, `PEER_ID=peer-1`, `LISTEN_ADDR=:8080`, `COORDINATOR_URL=https://coordinator:8080`, the TLS variables above, its membership path, and its own seed path.

The current dashboard and demo scripts target HTTP directly. They are not an authenticated browser gateway. Use an mTLS-capable operator client for this profile; a future UI gateway must authenticate the human operator and preserve these route boundaries. Cross-origin browser requests are rejected. Health checks also need a client certificate. The optional Ollama advisory client is separate from security RPC and retains its existing configuration.

Certificates and keys are loaded at startup. Rotation requires a controlled restart; there is no CRL/OCSP integration or live certificate reload. Do not restart an active incident casually: epoch, replay, and audit state are still process-local.

## Peer connectivity

`MESH_LISTEN_ADDR` selects the libp2p listen multiaddress. Set `MESH_MDNS_ENABLED=false` when using routed/static connectivity. `MESH_BOOTSTRAP` is a comma-separated list such as `/dns4/peer-2.example/tcp/9000/p2p/<registered-libp2p-id>`. Use the generated public `mesh-peer-ids.json` to construct addresses after key provisioning. Malformed or unregistered bootstrap IDs fail startup.

`MESH_ADVERTISE_ADDRS` optionally supplies comma-separated reachable transport multiaddresses, without `/p2p/...`. It replaces the default advertised addresses. Noise-authenticated connections are admitted only when the remote libp2p key belongs to the membership manifest. Application messages still undergo their independent signature and replay checks.

This provides configured connectivity across reachable networks, not DHT-based WAN discovery, relay service, NAT traversal, or evidence of WAN-scale operation. Firewall rules, reachability and failure behavior must be verified in the target deployment.

## Production prerequisites still open

| Work | Needed decisions and acceptance evidence |
|---|---|
| FROST | Select a reviewed implementation and ciphersuite; specify DKG participant authentication, share custody/recovery, persistent one-use nonce handling, aborts/retries, group-key enrollment, and independent ledger verification. Then run vectors and adversarial multiparty tests. |
| Hardware attestation | Select TPM/TEE/runtime provider; enroll endorsement/attestation roots; define measured-image/config policy, challenge freshness, workload and epoch binding, replay handling and renewal. Verify real device evidence and rejection of stale/mismatched/revoked evidence. |
| Secrets and operations | Choose secret manager/HSM and PKI, implement rotation/revocation, durable replay and audit state, operator authentication and network policy. Exercise service restart and incident recovery. |
| WAN | Choose private routed networks or discovery/relay architecture; validate admission, reconnection, partitions, latency and resource limits with the target topology. |

FROST signing and key generation are separate integration work: [RFC 9591](https://www.rfc-editor.org/rfc/rfc9591.html) specifies two-round signing and leaves general key generation outside its scope. A quorum of separate Ed25519 signatures is not a FROST signature. Software-signed workload claims are likewise not hardware attestation. Neither remaining item is marked complete by this change.

## Verification

`go test ./...` includes the original HTTP recovery tests plus a nine-service mTLS flow with fresh application keys and disposable test certificates: normal payment, IAM failure, failed 2-of-5 recovery, successful 3-of-5 recovery, and rejection after epoch burn. Negative tests cover role restrictions, missing/wrong certificates, plaintext downgrade, manifest validation, and ledger enforcement against manipulated authorization metadata. `go vet ./...` checks the Go packages; dashboard validation remains `npm run lint` and `npm run build`.
