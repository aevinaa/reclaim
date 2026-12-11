# Recovery Epoch

An epoch binds the incident, time bounds, fixed threshold, signer identities, allowed workloads/resources, capsule snapshot, maximum credential TTL, and ephemeral issuer public key. It follows the state machine documented in [ARCHITECTURE.md](../ARCHITECTURE.md).

The ephemeral private key is memory-only. Burning sets revocation to `BURNED`, transitions to `REVOKED`, and erases the key. Resource services consult current authorization, so burn invalidates credentials before their own expiry.

