import type { TopologyNode } from '../lib/topology'

/*
 * THE QUORUM MARK — RECLAIM's identity, drawn from live (mock) state.
 *
 * Five nodes on a ring, every pair connected (the full mesh). The peers that
 * signed the current epoch are joined into a solid teal polygon: the quorum
 * itself as a block of colour. A quarantined peer is pushed out of the ring;
 * an unreachable peer keeps its seat with a broken outline.
 *
 * The same geometry, reduced, is the logo.
 */

const rad = (d: number) => (d * Math.PI) / 180
const ANGLES = [-90, -18, 54, 126, 198]

const P = {
  teal: '#3db39f',
  ink: '#ebe6dc',
  muted: '#9ba3a5',
  faint: '#636f75',
  warn: '#d8a344',
  crit: '#d9604e',
  rule: '#2e4a5c',
  ground: '#0f1f2b',
}

export function QuorumMark({ nodes, className = '' }: { nodes: TopologyNode[]; className?: string }) {
  const S = 680
  const c = S / 2
  const R = 196
  const pos = (i: number, r = R) => ({ x: c + r * Math.cos(rad(ANGLES[i])), y: c + r * Math.sin(rad(ANGLES[i])) })
  const signedIdx = nodes.map((n, i) => (n.signed ? i : -1)).filter((i) => i >= 0)
  const poly = signedIdx.map((i) => pos(i))
  const signatures = signedIdx.length

  return (
    <svg viewBox={`0 0 ${S} ${S}`} className={`block h-auto w-full ${className}`} role="img" aria-label={`Quorum mark: ${signatures} of 5 peers signed; ${nodes.filter((n) => n.state === 'quarantined').map((n) => n.id).join(', ') || 'no peer'} quarantined.`}>
      <defs>
        <linearGradient id="qm-plane" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor="#6fdcc8" stopOpacity="0.95" />
          <stop offset="100%" stopColor="#2f9886" stopOpacity="0.9" />
        </linearGradient>
        <filter id="qm-lift" x="-60%" y="-60%" width="220%" height="220%">
          <feDropShadow dx="0" dy="6" stdDeviation="6" floodColor="#000" floodOpacity="0.5" />
        </filter>
      </defs>
      <circle cx={c} cy={c} r={R} fill="none" stroke={P.rule} strokeOpacity={0.7} />

      {/* the quorum: a solid block of colour between the signers */}
      {poly.length >= 3 && (
        <polygon points={poly.map((p) => `${p.x.toFixed(1)},${p.y.toFixed(1)}`).join(' ')} fill="url(#qm-plane)" filter="url(#qm-lift)" />
      )}

      {/* the full mesh: every pair, engraved through the block */}
      {nodes.map((_, i) =>
        nodes.map((__, j) => {
          if (j <= i) return null
          const a = pos(i)
          const b = pos(j)
          const q = nodes[i].state === 'quarantined' || nodes[j].state === 'quarantined'
          const inside = nodes[i].signed && nodes[j].signed
          return (
            <line
              key={`${i}-${j}`}
              x1={a.x}
              y1={a.y}
              x2={b.x}
              y2={b.y}
              stroke={inside ? P.ground : q ? P.crit : P.muted}
              strokeOpacity={inside ? 0.55 : q ? 0.35 : 0.45}
              strokeWidth={inside ? 1.5 : 1}
              strokeDasharray={q ? '2 5' : undefined}
            />
          )
        }),
      )}

      {/* nodes */}
      {nodes.map((n, i) => {
        const q = n.state === 'quarantined'
        const seat = pos(i)
        const p = q ? pos(i, R + 72) : seat
        const lp = pos(i, q ? R + 108 : R + 62)
        const cos = Math.cos(rad(ANGLES[i]))
        const anchor = cos > 0.3 ? 'start' : cos < -0.3 ? 'end' : 'middle'
        const unreachable = n.state === 'partitioned' || n.state === 'offline'
        return (
          <g key={n.id} filter="url(#qm-lift)">
            {q && (
              <>
                <circle cx={seat.x} cy={seat.y} r={9} fill={P.ground} stroke={P.crit} strokeDasharray="2 3" />
                <line x1={seat.x} y1={seat.y} x2={p.x} y2={p.y} stroke={P.crit} strokeDasharray="3 4" />
              </>
            )}
            {n.signed ? (
              <circle cx={p.x} cy={p.y} r={22} fill={P.ink} />
            ) : q ? (
              <rect x={p.x - 18} y={p.y - 18} width={36} height={36} fill={P.ground} stroke={P.crit} strokeWidth={2} />
            ) : (
              <circle cx={p.x} cy={p.y} r={20} fill={P.ground} stroke={unreachable ? P.warn : P.muted} strokeWidth={2} strokeDasharray={unreachable ? '6 5' : undefined} />
            )}
            <text
              x={p.x}
              y={p.y}
              dy="0.35em"
              textAnchor="middle"
              fontFamily="var(--font-mono)"
              fontSize="15"
              fontWeight={600}
              fill={n.signed ? P.ground : q ? P.crit : unreachable ? P.warn : P.ink}
            >
              {q ? '×' : `P${i + 1}`}
            </text>
            <text x={lp.x} y={lp.y - 7} textAnchor={anchor} fontFamily="var(--font-mono)" fontSize="15.5" fontWeight={500} fill={P.ink}>
              {n.id}
            </text>
            <text x={lp.x} y={lp.y + 12} textAnchor={anchor} fontFamily="var(--font-sans)" fontSize="13" fontWeight={500} fill={n.signed ? P.teal : q ? P.crit : unreachable ? P.warn : P.muted}>
              {n.signed ? 'Signed' : n.caption}
            </text>
          </g>
        )
      })}
    </svg>
  )
}
