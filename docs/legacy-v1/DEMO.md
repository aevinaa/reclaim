# Five-minute judge demo

Before presenting, run `make reset`, wait for all five topology nodes to become green, and open <http://localhost:3000>.

For the Windows local stack, run `scripts/start-local.ps1 -Restart` with Ollama running and start `scripts/start-dashboard.ps1`. In **Trust & AI**, wait for five analyst assessments and press **Pause auto recovery** before demonstrating the two-vote threshold below. Automatic recovery is enabled by default and otherwise collects the third vote for you.

1. **00:00 - Healthy.** Press **Run payment**. Show `NORMAL_IAM`, five distinct libp2p identities, the verified mesh links, and the signed machine identity.
2. **00:40 - Break trust.** Press **Withdraw primary trust**, wait 15 seconds for the cached credential to expire, then run payment. It fails although Payment, Ledger, and PostgreSQL remain alive. "Nothing was deleted. Trust was."
3. **01:20 - Declare.** Open Recovery and declare an incident. The coordinator creates an epoch candidate and an in-memory ephemeral issuer.
4. **01:30 - Prove threshold.** Approve Peer A and B. At 2/3, recovery remains unauthorized. Before the third vote, run **Replay a signed vote** and **Inject unknown peer**; both real signed messages are rejected. Approve Peer C; three independent Ed25519 signatures activate the epoch.
5. **02:10 - Attest and recover.** Press **Request identity and pay**. The coordinator compares image/config evidence with the quorum-witnessed capsule and issues a 60-second identity. Payment succeeds while Primary IAM still reads `COMPROMISED`.
6. **03:10 - Attack.** In Attack Lab alter workload evidence, request IAM administration, and partition Peer E. The controls exercise the actual attestation, permission, heartbeat, signing, and GossipSub paths; policy never reduces 3-of-5.
7. **04:00 - Forensics.** Verify the audit log. Show event hashes and signatures.
8. **04:20 - Burn.** Burn the epoch. Its issuer key is destroyed and ledger refuses the recovery credential. Reset to return the mesh to dormant operation.

Final line: "We do not back up the server that decides who to trust. We distribute the ability to rebuild trust itself."

To demonstrate the analyst and autonomous controls, reset, enable auto recovery, and open **Trust & AI**. Inject signed equivocation in a selected peer. Policy quarantines that key and replaces it with an eligible standby; if it authorized an epoch, that epoch is revoked and fresh recovery authorization is collected. The analyst then explains the verified conflicting signatures. Its inference takes longer than the policy action; stale assessments are marked until the new report arrives. Reset again to restore all five peers.
