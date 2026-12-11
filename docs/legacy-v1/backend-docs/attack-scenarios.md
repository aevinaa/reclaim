# Isolated attack scenarios

- IAM compromise toggles the real IAM issuer to fail closed. Cached JWTs expire normally.
- Rogue admission creates a fresh Ed25519 identity, signs a `PEER_HELLO`, and submits it to the same membership validator used for peer traffic. The unknown key is rejected.
- Workload tamper changes supplied image evidence; the next recovery request fails attestation.
- Replay retrieves an actual previously accepted vote envelope from a peer and re-enters the coordinator's signature, nonce, sequence, incident, and epoch validator. The reused nonce is rejected.
- Excess privilege submits `iam:admin` to the credential permission allowlist, where it is denied because the capsule does not authorize it.
- Partition and restore disable or enable the real peer's GossipSub publication, coordinator heartbeat, witnessing, and signing participation.
- Burn revokes live epoch state and destroys the ephemeral signing key.

These controls produce real protocol inputs and real service failures inside the local project. No control deploys malware, exploits third-party systems, or targets anything outside the local Compose environment.
