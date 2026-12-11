# Trust Capsule

The canonical capsule excludes mutable witness, status, and hash fields; sorts set-like arrays; uses stable JSON field order from its typed Go structure; and preserves timestamps in UTC. Required identity and digest fields are validated before hashing. The capsule captures workload, image, and configuration identity; dependencies; allowed resources and actions; normal and recovery identity; policy hash; priority; TTL; and prior-version link.

Peers sign the SHA-256 capsule hash independently. The demo requires three valid membership signatures before status becomes `KNOWN_GOOD`; historical objects are immutable by contract. Peer liveness already travels over encrypted libp2p GossipSub. Production persistence should append capsule versions to durable per-peer storage and move capsule proposal and witness exchange from local coordinator RPC onto an authenticated peer protocol.
