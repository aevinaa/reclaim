# Judge pitch

Cloud recovery usually assumes the authority that authenticates machines is still trustworthy. PhoenixMesh covers the opposite failure: applications and data are alive, but machine trust is gone.

Five pre-authorized witnesses remember known-good workload state. Any three can authorize a tightly scoped, temporary issuer; no peer can act alone, a random sixth node has no authority, workloads must attest to witnessed state, and every credential expires in seconds. The primary IAM stays offline during recovery.

PhoenixMesh is not backup IAM, decentralized storage, or blockchain. It is a provider-independent emergency machine-trust plane.

