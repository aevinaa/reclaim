// View-model for the quorum ring. Maps the existing data shapes (Peer,
// PeerLink, sandbox state) into the few facts the visual needs, without
// changing those shapes.
import { PEER_IDS } from '../data/mockData'
import { fmtTime } from './format'
import type { SandboxState } from '../data/simulations'
import type { LinkState, Peer, PeerId, PeerLink } from '../types'

export type NodeState = 'healthy' | 'degraded' | 'partitioned' | 'offline' | 'quarantined'

export interface TopologyNode {
  id: PeerId
  state: NodeState
  /** Signed the current Recovery Epoch. */
  signed: boolean
  caption: string
  /** Short annotation shown in the full schematic (e.g. "sig 09:13:11Z"). */
  note?: string
}

export function nodesFromPeers(peers: Peer[]): TopologyNode[] {
  return peers.map((p) => {
    let state: NodeState = 'healthy'
    if (p.identity === 'QUARANTINED') state = 'quarantined'
    else if (p.connection === 'PARTITIONED') state = 'partitioned'
    else if (p.connection === 'OFFLINE') state = 'offline'
    else if (p.connection === 'DEGRADED') state = 'degraded'
    const note =
      p.vote === 'APPROVED' && p.voteAt
        ? `sig ${fmtTime(p.voteAt)}Z`
        : p.vote === 'NO_RESPONSE'
          ? `timeout ${fmtTime(p.lastChallengeAt)}Z`
          : state === 'quarantined'
            ? `fail ${fmtTime(p.lastChallengeAt)}Z`
            : `chk ${fmtTime(p.lastChallengeAt)}Z`
    return { id: p.id, state, signed: p.vote === 'APPROVED', caption: captionFor[state], note }
  })
}

const captionFor: Record<NodeState, string> = {
  healthy: 'Verified',
  degraded: 'Degraded link',
  partitioned: 'Partitioned',
  offline: 'Offline',
  quarantined: 'Quarantined',
}

export function topologyFromSandbox(s: SandboxState): { nodes: TopologyNode[]; links: PeerLink[] } {
  const signers = s.epoch && s.epoch.state !== 'REVOKED' ? s.epoch.signers : []
  const nodes: TopologyNode[] = PEER_IDS.map((id) => {
    const p = s.peers[id]
    let state: NodeState = 'healthy'
    if (p.identity === 'QUARANTINED') state = 'quarantined'
    else if (p.connection === 'PARTITIONED') state = 'partitioned'
    else if (p.connection === 'OFFLINE') state = 'offline'
    return { id, state, signed: signers.includes(id), caption: captionFor[state] }
  })
  const links: PeerLink[] = []
  for (let i = 0; i < PEER_IDS.length; i++) {
    for (let j = i + 1; j < PEER_IDS.length; j++) {
      const a = s.peers[PEER_IDS[i]]
      const b = s.peers[PEER_IDS[j]]
      let state: LinkState = 'up'
      if (a.identity === 'QUARANTINED' || b.identity === 'QUARANTINED') state = 'blocked'
      else if (a.connection !== 'ONLINE' || b.connection !== 'ONLINE') state = 'down'
      links.push({ a: PEER_IDS[i], b: PEER_IDS[j], state, latencyMs: null })
    }
  }
  return { nodes, links }
}
