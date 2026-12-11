import { api } from '../api/gateway'
import { useResource } from '../api/Live'
import type { PeerView } from '../api/types'
import { AsOf, ResourceState, Simulated } from '../components/Live'
import { Badge, PageHeader, Panel } from '../components/ui'
import { fmtTime, short } from '../lib/format'

/* Pentagon layout: UI-only geometry. Every node state and link comes from the backend;
   a link is drawn only when BOTH peers report valid signed gossip from each other. */
function Topology({ peers }: { peers: PeerView[] }) {
  const pos = (i: number) => {
    const a = -Math.PI / 2 + (i * 2 * Math.PI) / peers.length
    return { x: 160 + 115 * Math.cos(a), y: 150 + 115 * Math.sin(a) }
  }
  const idx = new Map(peers.map((p, i) => [p.id, i]))
  const links: [number, number][] = []
  peers.forEach((p, i) => p.mutual_links.forEach((q) => {
    const j = idx.get(q)
    if (j !== undefined && j > i) links.push([i, j])
  }))
  return (
    <svg viewBox="0 0 320 300" className="mx-auto w-full max-w-[420px]" role="img" aria-label="Peer topology from mutually confirmed gossip">
      {links.map(([i, j]) => (
        <line key={`${i}-${j}`} x1={pos(i).x} y1={pos(i).y} x2={pos(j).x} y2={pos(j).y} stroke="rgba(255,255,255,0.28)" strokeWidth={1.5} />
      ))}
      {peers.map((p, i) => {
        const c = p.quarantined ? '#e0444f' : p.eligible ? '#4fd18b' : p.reachable ? '#f2b84b' : '#6b6670'
        return (
          <g key={p.id}>
            <circle cx={pos(i).x} cy={pos(i).y} r={22} fill="#141215" stroke={c} strokeWidth={2.5} />
            <text x={pos(i).x} y={pos(i).y + 4} textAnchor="middle" fontSize={11} fill="#ece9ee">
              {p.id.replace('peer-', 'P')}
            </text>
          </g>
        )
      })}
    </svg>
  )
}

export function Network() {
  const r = useResource(api.peers)
  return (
    <div className="space-y-8">
      <PageHeader eyebrow="Peer Network" title="Five independent peers" description="Membership from the EA-signed manifest. Reachability from signed challenges; links from mutually signed gossip." aside={r.data && <AsOf serverTime={r.data.server_time} fetchedAt={r.fetchedAt} />} />
      <ResourceState r={r} what="peers">
        {(v) => (
          <div className="grid gap-6 lg:grid-cols-[minmax(0,380px)_1fr]">
            <Panel title={v.safe_mode ? 'SAFE MODE' : `${v.eligible} of ${v.peers.length} eligible`} description={`Manifest v${v.membership_version} · threshold ${v.threshold}`}>
              <Topology peers={v.peers} />
              <p className="mt-2 text-center text-[12.5px] text-faint">green eligible · amber reachable, not eligible · red quarantined · grey unreachable</p>
            </Panel>
            <div className="grid gap-3">
              {v.peers.map((p) => (
                <Panel key={p.id}>
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-[15px] font-semibold text-ink">{p.id}</span>
                    <Badge tone={p.membership_status === 'ACTIVE' ? 'ok' : 'crimson'}>{p.membership_status}</Badge>
                    <Badge tone={p.state === 'LIVE' ? 'ok' : p.state === 'OFFLINE' ? 'warn' : 'crimson'}>{p.state}</Badge>
                    {p.eligible ? <Badge tone="ok">ELIGIBLE</Badge> : <Badge tone="warn">NOT ELIGIBLE</Badge>}
                    {p.lab_simulated_offline && (
                      <>
                        <Badge tone="violet">OFFLINE</Badge>
                        <Simulated />
                      </>
                    )}
                    {p.lab_byzantine && (
                      <>
                        <Badge tone="violet">BYZANTINE</Badge>
                        <Simulated />
                      </>
                    )}
                  </div>
                  <dl className="mt-2 grid grid-cols-2 gap-x-4 gap-y-1 text-[13px] sm:grid-cols-3">
                    <dt className="text-faint">key</dt>
                    <dd className="col-span-1 font-mono sm:col-span-2">{p.key_fingerprint}</dd>
                    <dt className="text-faint">challenge</dt>
                    <dd className="sm:col-span-2">{p.reachable ? `ok ${fmtTime(p.last_challenge_ok)}` : p.state === 'SUSPECT' ? `answered, but its evidence did not verify${p.last_error ? ` (${p.last_error})` : ''}` : `unreachable${p.last_error ? ` (${p.last_error})` : ''}`}</dd>
                    <dt className="text-faint">mutual links</dt>
                    <dd className="sm:col-span-2">{p.mutual_links.length ? p.mutual_links.join(', ') : 'none'}</dd>
                    <dt className="text-faint">capsule witnessed</dt>
                    <dd className="sm:col-span-2">{p.witnessed_current_capsule ? 'yes' : 'no'}</dd>
                    <dt className="text-faint">audit checkpoint</dt>
                    <dd className="sm:col-span-2">#{p.checkpoint_seq}</dd>
                    {p.quarantine_proof && (
                      <>
                        <dt className="text-faint">equivocation proof</dt>
                        <dd className="font-mono sm:col-span-2">{short(p.quarantine_proof, 12, 6)}</dd>
                      </>
                    )}
                  </dl>
                </Panel>
              ))}
            </div>
          </div>
        )}
      </ResourceState>
      <p className="text-[13px] text-faint">Real faults (process or container kills, partitions) are run from the host with reclaim fault; this page shows their observed effects. Membership changes and lifting quarantine need a new EA-signed manifest.</p>
    </div>
  )
}
