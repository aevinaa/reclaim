import { useMemo, useState } from 'react'
import { Activity, Fingerprint, KeyRound, Layers, Lock, Radio, ShieldAlert, User, Wifi, WifiOff } from 'lucide-react'
import { useCoordinatorState } from '../api/BackendProvider'
import { coordinator } from '../api/coordinator'
import { useOperation } from '../api/useOperation'
import type { CoordinatorState, Peer } from '../api/types'
import { Badge, Button, Code, Dot, Empty, KeyValue, Outcome, PageHeader, Panel, statusTone } from '../components/ui'
import { fmtAgo, fmtDateTime, isUnsetTime, list, peerShort, short } from '../lib/format'

/** Mirrors the coordinator's liveness rule: VERIFIED and heartbeat younger than 8 s. */
function eligible(p: Peer, now = Date.now()) {
  return p.status === 'VERIFIED' && !isUnsetTime(p.last_heartbeat) && now - new Date(p.last_heartbeat).getTime() < 8000
}

function nodeTone(p: Peer) {
  return statusTone(p.status)
}

/* ── Topology ───────────────────────────────────────────────────────── */

function Topology({ s, selected, onSelect }: { s: CoordinatorState; selected: string | null; onSelect: (id: string) => void }) {
  const n = s.peers.length
  const pos = (i: number) => {
    const a = ((-90 + (360 / n) * i) * Math.PI) / 180
    return { x: 50 + 38 * Math.cos(a), y: 50 + 38 * Math.sin(a) }
  }
  const index = new Map(s.peers.map((p, i) => [p.id, i]))
  const signers = new Set(s.epoch?.approved_peer_ids ?? [])
  return (
    <div className="relative mx-auto aspect-square w-full max-w-[540px]">
      <svg viewBox="0 0 100 100" className="absolute inset-0 h-full w-full overflow-visible" aria-hidden>
        <defs>
          <radialGradient id="net-core" cx="50%" cy="50%" r="50%">
            <stop offset="0%" stopColor="#e0444f" stopOpacity="0.28" />
            <stop offset="100%" stopColor="#e0444f" stopOpacity="0" />
          </radialGradient>
        </defs>
        <circle cx="50" cy="50" r="38" fill="none" stroke="rgb(255 255 255 / 0.14)" strokeWidth="0.25" strokeDasharray="0.8 1.2" />
        <circle cx="50" cy="50" r="22" fill="url(#net-core)" />
        {/* Verified gossip links reported by the peers themselves (GET /mesh/status via /api/state). */}
        {s.mesh_links.map((l) => {
          const a = index.get(l.source)
          const b = index.get(l.target)
          if (a === undefined || b === undefined) return null
          const pa = pos(a)
          const pb = pos(b)
          const hot = selected !== null && (l.source === selected || l.target === selected)
          const dim = selected !== null && !hot
          return (
            <g key={`${l.source}-${l.target}`} style={{ transition: 'opacity 300ms' }} opacity={dim ? 0.25 : 1}>
              <line x1={pa.x} y1={pa.y} x2={pb.x} y2={pb.y} stroke={hot ? '#e0444f' : 'rgb(255 255 255 / 0.22)'} strokeWidth={hot ? 0.45 : 0.3} />
              {hot && <line x1={pa.x} y1={pa.y} x2={pb.x} y2={pb.y} stroke="#ffb3b8" strokeWidth="0.6" strokeLinecap="round" className="flow" />}
            </g>
          )
        })}
        {/* Each signer's vote flowing into the quorum. */}
        {s.peers.map((p, i) =>
          signers.has(p.id) ? (
            <line key={`sig-${p.id}`} x1={pos(i).x} y1={pos(i).y} x2="50" y2="50" stroke="#e0444f" strokeOpacity="0.55" strokeWidth="0.35" strokeDasharray="1 1.2" />
          ) : null,
        )}
      </svg>

      {/* Quorum core */}
      <div className="absolute left-1/2 top-1/2 flex w-[28%] min-w-[96px] max-w-[150px] -translate-x-1/2 -translate-y-1/2 flex-col items-center">
        <div className="relative w-full float">
        <svg viewBox="0 0 120 90" className="w-full" aria-hidden>
          <path d="M60 10 L110 35 L60 60 L10 35 Z" fill="rgb(255 255 255 / 0.06)" stroke="rgb(255 255 255 / 0.18)" />
          <path d="M10 48 L60 73 L110 48 L110 52 L60 77 L10 52 Z" fill="#4a1019" />
          <path d="M60 23 L110 48 L60 73 L10 48 Z" fill="url(#core-g)" stroke="rgb(255 150 155 / 0.5)" />
          <defs>
            <linearGradient id="core-g" x1="0" y1="0" x2="1" y2="1">
              <stop offset="0%" stopColor="#f0606a" />
              <stop offset="100%" stopColor="#6e1823" />
            </linearGradient>
          </defs>
        </svg>
        <Lock className="absolute left-1/2 top-[53%] h-5 w-5 -translate-x-1/2 -translate-y-1/2 text-[#ffe9ea] [filter:drop-shadow(0_2px_6px_rgb(0_0_0/0.5))]" aria-hidden />
        </div>
        <p className="relative mt-2 whitespace-nowrap rounded-full bg-[#121013]/85 px-2.5 py-0.5 text-center text-[13px] text-muted ring-1 ring-inset ring-line backdrop-blur">
          <span className="text-[15px] text-ink">{s.quorum.votes}</span> / {s.quorum.threshold} signatures
        </p>
      </div>

      {/* Peers */}
      {s.peers.map((p, i) => {
        const { x, y } = pos(i)
        const sel = selected === p.id
        const tone = nodeTone(p)
        const ring = { ok: 'ring-white/20', warn: 'ring-warn/50', crimson: 'ring-crimson/70', violet: 'ring-violet/50', neutral: 'ring-white/15' }[tone]
        return (
          <button
            key={p.id}
            type="button"
            onClick={() => onSelect(p.id)}
            aria-pressed={sel}
            aria-label={`${p.id}, ${p.status}${signers.has(p.id) ? ', signed the current epoch' : ''}`}
            className="group absolute -translate-x-1/2 -translate-y-1/2"
            style={{ left: `${x}%`, top: `${y}%` }}
          >
            <span
              className={`flex h-[clamp(52px,12vw,68px)] w-[clamp(52px,12vw,68px)] flex-col items-center justify-center rounded-full bg-[#151316]/90 ring-1 backdrop-blur-xl transition-[transform,box-shadow] duration-300 ease-[var(--ease)] group-hover:-translate-y-0.5 ${ring} ${
                sel ? 'scale-110 shadow-[0_0_0_4px_rgb(224_68_79/0.18),0_12px_30px_-10px_rgb(224_68_79/0.6)] !ring-crimson' : 'shadow-[0_12px_30px_-14px_rgb(0_0_0/0.9)]'
              }`}
            >
              {p.status === 'QUARANTINED' ? <ShieldAlert className="h-5 w-5 text-crimson-soft" /> : <User className="h-5 w-5 text-ink" strokeWidth={1.6} />}
              <span className="mt-0.5 flex items-center gap-1 text-[11.5px] font-semibold text-muted">
                <Dot tone={tone} />
                {peerShort(p.id)}
              </span>
            </span>
          </button>
        )
      })}
    </div>
  )
}

/* ── Peer detail ────────────────────────────────────────────────────── */

function PeerDetail({ s, peer }: { s: CoordinatorState; peer: Peer }) {
  const op = useOperation()
  const evidence = s.trust_evidence[peer.id]
  const node = s.mesh_nodes.find((m) => m.peer_id === peer.id)
  const links = s.mesh_links.filter((l) => l.source === peer.id || l.target === peer.id)
  const selectedSigner = (s.automation.selected_signers ?? []).includes(peer.id)
  const signed = Boolean(s.epoch?.authorization_signatures?.[peer.id])
  // The coordinator's partition fault (kill-peer / restore-peer) is wired to peer-5 only.
  const partitionable = peer.id === 'peer-5'
  return (
    <Panel
      title={
        <span className="flex items-center gap-3">
          <span className="font-mono">{peer.id}</span>
          <Badge tone={statusTone(peer.status)}>{peer.status}</Badge>
        </span>
      }
      description={peer.label}
    >
      <div className="flex flex-wrap gap-2 pb-4">
        {eligible(peer) ? <Badge tone="ok">Eligible to sign</Badge> : <Badge tone="warn">Not eligible to sign</Badge>}
        {selectedSigner && <Badge tone="violet">Selected signer</Badge>}
        {signed && <Badge tone="crimson">Signed current epoch</Badge>}
      </div>
      <KeyValue
        rows={[
          ['Last heartbeat', isUnsetTime(peer.last_heartbeat) ? 'Never' : `${fmtAgo(peer.last_heartbeat)} · ${fmtDateTime(peer.last_heartbeat)}`],
          ['Roles', list(peer.roles)],
          ['Recovery participant', peer.recovery_participant ? 'Yes' : 'No'],
          ['Fingerprint', <Code title={peer.fingerprint}>{short(peer.fingerprint, 16, 6)}</Code>],
          ['Ed25519 key', <Code title={peer.public_key}>{short(peer.public_key, 14, 6)}</Code>],
        ]}
      />
      <h3 className="mt-6 text-[14px] font-medium text-ink">Latest identity challenge</h3>
      {evidence ? (
        <KeyValue
          className="mt-1"
          rows={[
            ['Verdict', <Badge tone={statusTone(evidence.verdict)}>{evidence.verdict}</Badge>],
            ['Reason', evidence.reason],
            ['Checked', `${fmtAgo(evidence.checked_at)} · ${evidence.latency_ms} ms`],
            ['Proof hash', <Code title={evidence.proof_hash}>{short(evidence.proof_hash, 14, 6)}</Code>],
          ]}
        />
      ) : (
        <p className="mt-2 text-[14px] text-muted">The coordinator has not recorded a challenge result for this peer.</p>
      )}
      <h3 className="mt-6 text-[14px] font-medium text-ink">Mesh evidence</h3>
      {node ? (
        <KeyValue
          className="mt-1"
          rows={[
            ['libp2p ID', <Code title={node.libp2p_peer_id}>{short(node.libp2p_peer_id, 16, 6)}</Code>],
            ['Listening', list(node.listen_addresses)],
            ['Gossip links', links.length ? links.map((l) => (l.source === peer.id ? l.target : l.source)).join(', ') : 'None verified'],
          ]}
        />
      ) : (
        <p className="mt-2 text-[14px] text-muted">This peer did not answer GET /mesh/status.</p>
      )}

      <h3 className="mt-6 text-[14px] font-medium text-ink">Fault injection</h3>
      <p className="mt-1 text-[13.5px] text-muted">These call the backend's lab and fault endpoints. Effects are real and are written to the audit chain.</p>
      <div className="mt-3 flex flex-wrap gap-2">
        <Button
          size="sm"
          variant="danger"
          busy={op.pending === 'equivocate'}
          disabled={op.disabled || peer.status === 'QUARANTINED'}
          onClick={() => {
            if (!window.confirm(`Make ${peer.id} sign contradictory statements? The coordinator will quarantine it once it detects the equivocation. Only the demo reset clears quarantine.`)) return
            void op.run('equivocate', `Inject equivocation into ${peer.id}`, () => coordinator.equivocate(peer.id), (r) => r.data.message)
          }}
        >
          Inject signed equivocation
        </Button>
        {partitionable && (
          <>
            <Button size="sm" icon={<WifiOff className="h-4 w-4" />} busy={op.pending === 'kill'} disabled={op.disabled} onClick={() => void op.run('kill', 'Partition peer-5', () => coordinator.action('kill-peer'), () => 'peer-5 stopped signing and gossiping')}>
              Partition
            </Button>
            <Button size="sm" icon={<Wifi className="h-4 w-4" />} busy={op.pending === 'restore'} disabled={op.disabled} onClick={() => void op.run('restore', 'Restore peer-5', () => coordinator.action('restore-peer'), () => 'peer-5 resumed; it becomes eligible again after a fresh identity proof')}>
              Restore
            </Button>
          </>
        )}
      </div>
      {!partitionable && <p className="mt-2 text-[13px] text-faint">The backend's partition fault (kill-peer / restore-peer) targets peer-5 only.</p>}
      <div className="mt-4">
        <Outcome outcome={op.outcome} onDismiss={op.clear} />
      </div>
    </Panel>
  )
}

/* ── Page ───────────────────────────────────────────────────────────── */

export function Network() {
  const s = useCoordinatorState()
  const [selected, setSelected] = useState<string | null>(null)
  const peer = s.peers.find((p) => p.id === selected) ?? null
  const now = Date.now()
  const eligibleCount = s.peers.filter((p) => eligible(p, now)).length
  const challenged = Object.values(s.trust_evidence).filter((e) => e.identity_verified).length
  const transport = useMemo(() => [...new Set(s.mesh_links.map((l) => l.transport))].join(', '), [s.mesh_links])

  const statusRows: { icon: typeof Wifi; text: string; tone: 'ok' | 'warn' | 'crimson' }[] = [
    {
      icon: Wifi,
      text: eligibleCount === s.peers.length ? 'All peers reachable and verified' : `${eligibleCount} of ${s.peers.length} peers verified and reachable`,
      tone: eligibleCount >= s.quorum.threshold ? (eligibleCount === s.peers.length ? 'ok' : 'warn') : 'crimson',
    },
    { icon: Layers, text: `Quorum policy: ${s.quorum.threshold}-of-${s.peers.length}`, tone: 'ok' },
    { icon: KeyRound, text: `Identity challenges answered: ${challenged} of ${s.peers.length}`, tone: challenged >= s.quorum.threshold ? 'ok' : 'crimson' },
    { icon: Radio, text: s.mesh_links.length ? `${s.mesh_links.length} verified gossip links${transport ? ` · ${transport}` : ''}` : 'No verified gossip links reported', tone: s.mesh_links.length ? 'ok' : 'warn' },
    { icon: Activity, text: `Security level: ${s.security_level === 'SAFE_MODE' ? 'Safe mode — new credentials blocked' : 'Secure'}`, tone: s.security_level === 'SECURE' ? 'ok' : 'crimson' },
  ]

  return (
    <div>
      <PageHeader
        eyebrow="Network"
        title="Peer Network"
        description={`A set of ${s.peers.length} independent, cryptographically identified peers that collectively authorize recovery. Select a peer to inspect its evidence.`}
        aside={
          <span className="rounded-lg px-4 py-2 text-[14px] text-ink ring-1 ring-inset ring-line-strong">
            {s.peers.length} peers · {s.quorum.threshold}-of-{s.peers.length} quorum
          </span>
        }
      />

      <div className="grid items-start gap-6 lg:grid-cols-[minmax(0,1.15fr)_minmax(0,0.85fr)]">
        <div className="glass-panel fade-in px-4 py-8 sm:px-8">
          <Topology s={s} selected={selected} onSelect={(id) => setSelected((cur) => (cur === id ? null : id))} />
          <p className="mt-6 text-center text-[13px] text-faint">
            Lines are gossip links each peer reports as verified. Dashed crimson lines are signatures on the current epoch.
          </p>
        </div>

        <div className="space-y-6">
          <Panel title="Network status">
            <ul className="divide-y divide-line">
              {statusRows.map((r) => (
                <li key={r.text} className="flex items-center gap-3 py-3 text-[14.5px] text-ink">
                  <r.icon className={`h-[18px] w-[18px] ${r.tone === 'ok' ? 'text-ok' : r.tone === 'warn' ? 'text-warn' : 'text-crimson-soft'}`} aria-hidden />
                  {r.text}
                </li>
              ))}
            </ul>
          </Panel>
          {peer ? <PeerDetail key={peer.id} s={s} peer={peer} /> : <Empty>Select a peer on the map or in the register to see its identity proof, mesh evidence and fault controls.</Empty>}
        </div>
      </div>

      <Panel className="mt-6" title="Peer register" description="Registered membership with live status">
        <div className="-mx-2 overflow-x-auto">
          <table className="w-full min-w-[720px] text-left text-[14px]">
            <thead className="text-[13px] text-faint">
              <tr>
                <th className="px-2 py-2 font-medium">Peer</th>
                <th className="px-2 py-2 font-medium">Status</th>
                <th className="px-2 py-2 font-medium">Challenge</th>
                <th className="px-2 py-2 font-medium">Heartbeat</th>
                <th className="px-2 py-2 font-medium">Fingerprint</th>
                <th className="px-2 py-2 font-medium">Current epoch</th>
              </tr>
            </thead>
            <tbody>
              {s.peers.map((p) => {
                const e = s.trust_evidence[p.id]
                return (
                  <tr
                    key={p.id}
                    tabIndex={0}
                    onClick={() => setSelected(p.id)}
                    onKeyDown={(ev) => (ev.key === 'Enter' || ev.key === ' ') && (ev.preventDefault(), setSelected(p.id))}
                    aria-selected={selected === p.id}
                    className={`cursor-pointer border-t border-line transition-colors hover:bg-white/[0.03] ${selected === p.id ? 'bg-crimson/[0.06]' : ''}`}
                  >
                    <td className="px-2 py-3 font-mono text-ink">{p.id}</td>
                    <td className="px-2 py-3">
                      <Badge tone={statusTone(p.status)}>{p.status}</Badge>
                    </td>
                    <td className="px-2 py-3">{e ? <Badge tone={statusTone(e.verdict)}>{e.verdict}</Badge> : <span className="text-faint">—</span>}</td>
                    <td className="px-2 py-3 text-muted">{isUnsetTime(p.last_heartbeat) ? 'Never' : fmtAgo(p.last_heartbeat, now)}</td>
                    <td className="px-2 py-3">
                      <span className="flex items-center gap-1.5 text-muted">
                        <Fingerprint className="h-3.5 w-3.5" aria-hidden />
                        <span className="font-mono text-[13px]">{short(p.fingerprint, 10, 4)}</span>
                      </span>
                    </td>
                    <td className="px-2 py-3 text-muted">{s.epoch?.authorization_signatures?.[p.id] ? 'Signed' : s.epoch ? 'Not signed' : '—'}</td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      </Panel>
    </div>
  )
}
