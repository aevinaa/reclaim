# Signed protocol v1

All security-sensitive messages carry `protocol_version`, `type`, `sender_peer_id`, `message_id`, UTC `timestamp`, random `nonce`, monotonic `sequence`, optional `incident_id` and `epoch_id`, `payload_hash`, payload, and Ed25519 signature. The signature covers the envelope metadata and payload hash. Maximum accepted clock skew is 45 seconds.

Message vocabulary: `PEER_HELLO`, `PEER_HEARTBEAT`, `CAPSULE_PROPOSAL`, `CAPSULE_WITNESS`, `CAPSULE_REVOKE`, `INCIDENT_DECLARE`, `RECOVERY_VOTE`, `RECOVERY_REJECT`, `EPOCH_AUTHORIZATION`, `EPOCH_ACTIVATE`, `EPOCH_REVOKE`, `ATTESTATION_CHALLENGE`, `ATTESTATION_RESPONSE`, `CREDENTIAL_REQUEST`, `CREDENTIAL_RESPONSE`, `CREDENTIAL_REJECT`, `PEER_SUSPICION`, `PEER_QUARANTINE`, `AUDIT_EVENT`.

Validation is fail-closed. Discovery never grants authorization. A recovery vote is accepted once per registered, verified, recovery-enabled peer and only for the current authorization hash, incident, and epoch. Duplicate peer votes do not increment quorum.

## Peer event transport

Every peer starts a libp2p host from its configured Ed25519 identity. Peers connect with Noise encryption, discover locally through mDNS and deterministic Compose bootstrap, subscribe to `phoenixmesh.security.v1` through GossipSub, and independently validate the signed application envelope before reporting another application peer as verified. Network reachability alone never adds a member.

## HTTP demo mapping

| Operation | Endpoint |
|---|---|
| State | `GET /api/state` |
| SSE security events | `GET /api/events` |
| Declare | `POST /api/recovery/declare` |
| Solicit peer vote | `POST /api/recovery/vote/{peerID}` |
| Request credential | `POST /api/credentials` |
| Epoch verification document | `GET /api/epoch/authorization` |
| Audit verification | `POST /api/audit/verify` |
| Isolated adversarial action | `POST /api/actions/{action}` |
