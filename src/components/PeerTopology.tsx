import { useId, useState } from 'react'
import type { KeyboardEvent } from 'react'
import type { NodeState, TopologyNode } from '../lib/topology'
import type { LinkState, PeerId, PeerLink } from '../types'
import { parallax } from '../lib/parallax'

/*
 * TRUST MESH SCHEMATIC — RECLAIM's signature drawing.
 *
 *   • Inner circle: the trust boundary. Peers sit on it at 72° intervals.
 *   • Vote ring: each peer owns a 62° arc; the arc is drawn in when that peer
 *     has signed the current Recovery Epoch. Three lit arcs = 3 of 5.
 *   • Chords: mesh links. Live links carry their latency; a degraded link
 *     drifts slowly; a down link is dotted.
 *   • A quarantined peer is ejected beyond the dial and tethered to its seat.
 *
 * DEPTH. The drawing stays square-on; depth comes from five layers that
 * shift by different amounts as the pointer moves (see DepthStage):
 * ground −3 px, shadows +1, links +3, hub +5, peers +8. Live peers float on
 * a lit seat above a contact shadow; unreachable peers rest flat. Hovering
 * or selecting a peer raises it further, widens its shadow and sends a
 * signal along its working links.
 */

const W = 720
const H = 600
const CX = 360
const CY = 300
const R = 160 // trust boundary
const G = 196 // vote ring
const D = 212 // dial
const Q = 244 // ejected radius

const C = {
  ok: '#3db39f',
  warn: '#d8a344',
  crit: '#d9604e',
  ink: '#ebe6dc',
  muted: '#9ba3a5',
  faint: '#636f75',
  line: '#2e3f4b',
  hair: '#1f2c36',
  canvas: '#0d141a',
}

const stateColor: Record<NodeState, string> = {
  healthy: C.ok,
  degraded: C.warn,
  partitioned: C.warn,
  offline: C.warn,
  quarantined: C.crit,
}

const rad = (deg: number) => (deg * Math.PI) / 180
const polar = (r: number, deg: number) => ({ x: CX + r * Math.cos(rad(deg)), y: CY + r * Math.sin(rad(deg)) })
const angleOf = (i: number) => -90 + i * 72

function arcPath(r: number, a0: number, a1: number) {
  const p0 = polar(r, a0)
  const p1 = polar(r, a1)
  return `M ${p0.x.toFixed(2)} ${p0.y.toFixed(2)} A ${r} ${r} 0 0 1 ${p1.x.toFixed(2)} ${p1.y.toFixed(2)}`
}

const linkStyle: Record<Exclude<LinkState, 'blocked'>, { stroke: string; dash?: string; opacity: number; width: number }> = {
  up: { stroke: C.ink, opacity: 0.6, width: 1.25 },
  degraded: { stroke: C.warn, dash: '6 4', opacity: 0.95, width: 1.25 },
  down: { stroke: C.faint, dash: '1 5', opacity: 0.95, width: 1.5 },
}

const linkLabel: Record<LinkState, string> = { up: 'connected', degraded: 'degraded', down: 'down', blocked: 'blocked' }

interface PeerTopologyProps {
  nodes: TopologyNode[]
  links: PeerLink[]
  threshold: number
  selectedId?: PeerId | null
  /** When omitted the drawing is display-only (no focusable nodes). */
  onSelect?: (id: PeerId) => void
  label?: string
  className?: string
  /** Small rendering: larger type, no annotations or drawing furniture. */
  compact?: boolean
  /** Background colour behind the drawing (for label halos and cut-outs). */
  ground?: string
}

export function PeerTopology({ nodes, links, threshold, selectedId = null, onSelect, label, className = '', compact = false, ground = C.canvas }: PeerTopologyProps) {
  const uid = useId().replace(/:/g, '')
  const [hover, setHover] = useState<PeerId | null>(null)
  const focus = hover ?? selectedId
  const k = compact ? 1.7 : 1
  const index = new Map(nodes.map((n, i) => [n.id, i]))
  const byId = new Map(nodes.map((n) => [n.id, n]))
  const signatures = nodes.filter((n) => n.signed).length
  const met = signatures >= threshold
  const interactive = Boolean(onSelect)

  const onKey = (e: KeyboardEvent<SVGGElement>, id: PeerId) => {
    if (onSelect && (e.key === 'Enter' || e.key === ' ')) {
      e.preventDefault()
      onSelect(id)
    }
  }

  const halo = { stroke: ground, strokeWidth: 6, strokeLinejoin: 'round' as const, paintOrder: 'stroke' as const }
  const ease = 'var(--ease-out)'

  /* Geometry shared by every layer */
  const seat = (n: TopologyNode, i: number) => polar(n.state === 'quarantined' ? Q : R, angleOf(i))
  const live = (n: TopologyNode) => n.state === 'healthy' || n.state === 'degraded'
  /** How high a peer floats: live peers hover, the rest rest on the ground. */
  const height = (n: TopologyNode) => {
    const base = live(n) || n.state === 'quarantined' ? 1 : 0
    if (selectedId === n.id) return base + 1.6
    if (interactive && focus === n.id) return base + 0.8
    return base
  }
  const visibleLinks = links.filter((l) => {
    const na = byId.get(l.a)
    const nb = byId.get(l.b)
    return na && nb && l.state !== 'blocked' && na.state !== 'quarantined' && nb.state !== 'quarantined'
  })
  const linkGeom = (l: PeerLink) => {
    const ia = index.get(l.a) ?? 0
    const ib = index.get(l.b) ?? 0
    return { ia, ib, pa: polar(R, angleOf(ia)), pb: polar(R, angleOf(ib)) }
  }
  const linkDim = (l: PeerLink) => focus !== null && l.a !== focus && l.b !== focus

  return (
    <svg
      viewBox={`0 0 ${W} ${H}`}
      className={`block h-auto w-full select-none overflow-visible ${className}`}
      role="group"
      aria-label={label ?? `Trust mesh: ${signatures} of ${nodes.length} peers signed; threshold ${threshold}.`}
    >
      <defs>
        {/* Peer body: a lit sphere — key light up-left, colour core, darker rim. */}
        {(['ok', 'warn', 'crit'] as const).map((k2) => (
          <radialGradient key={k2} id={`${uid}-sphere-${k2}`} cx="36%" cy="30%" r="78%">
            <stop offset="0%" stopColor="#ffffff" stopOpacity="0.75" />
            <stop offset="28%" stopColor={C[k2]} />
            <stop offset="78%" stopColor={C[k2]} stopOpacity="0.78" />
            <stop offset="100%" stopColor="#06110f" stopOpacity="0.9" />
          </radialGradient>
        ))}
        {/* Seat: the translucent disc a peer rests on, lit from above. */}
        <linearGradient id={`${uid}-plate`} x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor="#2a3d4a" stopOpacity="0.95" />
          <stop offset="100%" stopColor="#111c24" stopOpacity="0.95" />
        </linearGradient>
        <radialGradient id={`${uid}-hub`} cx="50%" cy="28%" r="75%">
          <stop offset="0%" stopColor="#22343f" />
          <stop offset="100%" stopColor="#0f1a22" />
        </radialGradient>
        {/* Soft light pooled under the mesh: the ground the peers float over. */}
        <radialGradient id={`${uid}-floor`} cx="50%" cy="50%" r="50%">
          <stop offset="0%" stopColor="#3db39f" stopOpacity="0.07" />
          <stop offset="100%" stopColor="#3db39f" stopOpacity="0" />
        </radialGradient>
        <radialGradient id={`${uid}-glow`} cx="50%" cy="50%" r="50%">
          <stop offset="55%" stopColor="#ffffff" stopOpacity="0.1" />
          <stop offset="100%" stopColor="#ffffff" stopOpacity="0" />
        </radialGradient>
        <filter id={`${uid}-blur`} x="-50%" y="-50%" width="200%" height="200%">
          <feGaussianBlur stdDeviation="4" />
        </filter>
        <filter id={`${uid}-soft`} x="-10%" y="-40%" width="120%" height="180%">
          <feGaussianBlur stdDeviation="2.6" />
        </filter>
        <filter id={`${uid}-spec`} x="-50%" y="-50%" width="200%" height="200%">
          <feGaussianBlur stdDeviation="0.7" />
        </filter>
        <marker id={`${uid}-sig`} viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
          <path d="M0 0 L10 5 L0 10 z" fill={C.ok} />
        </marker>
        <marker id={`${uid}-chk`} viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
          <path d="M0 0 L10 5 L0 10 z" fill={C.warn} />
        </marker>
      </defs>

      {/* ── LAYER 1 · ground (recedes) ─────────────────────────────────── */}
      <g style={{ ...parallax(-3), pointerEvents: 'none' }} aria-hidden>
        {!compact && <ellipse cx={CX} cy={CY + 8} rx={D + 40} ry={D + 20} fill={`url(#${uid}-floor)`} />}
        {!compact && <circle cx={CX} cy={CY} r={R - 52} fill="none" stroke={C.hair} strokeDasharray="2 6" />}

        {/* Quorum region: the area spanned by the peers that signed */}
        {(() => {
          const seats = nodes.map((n, i) => (n.signed ? polar(R, angleOf(i)) : null)).filter(Boolean) as { x: number; y: number }[]
          return seats.length >= 3 ? (
            <polygon points={seats.map((p) => `${p.x.toFixed(1)},${p.y.toFixed(1)}`).join(' ')} fill={C.ok} opacity={compact ? 0.16 : 0.09} />
          ) : null
        })()}

        {/* Trust boundary */}
        <circle cx={CX} cy={CY} r={R} fill="none" stroke={C.line} strokeWidth={1} />

        {/* Vote ring: one arc per peer */}
        {nodes.map((n, i) => {
          const a = angleOf(i)
          const q = n.state === 'quarantined'
          return (
            <g key={`arc-${n.id}`}>
              <path d={arcPath(G, a - 31, a + 31)} fill="none" stroke={q ? C.crit : C.line} strokeWidth={1.5 * k} strokeDasharray={q ? '1 6' : undefined} strokeLinecap="round" opacity={q ? 0.75 : 1} />
              {n.signed && (
                <path d={arcPath(G, a - 31, a + 31)} pathLength={1} className="draw-in" fill="none" stroke={C.ok} strokeWidth={3.25 * k} strokeLinecap="round">
                  <title>{`${n.id} signed the current epoch`}</title>
                </path>
              )}
            </g>
          )
        })}

        {/* Ejection tethers */}
        {nodes.map((n, i) => {
          if (n.state !== 'quarantined') return null
          const a = angleOf(i)
          const st = polar(R, a)
          const out = polar(Q, a)
          return (
            <g key={`eject-${n.id}`}>
              <line x1={st.x} y1={st.y} x2={out.x} y2={out.y} stroke={C.crit} strokeWidth={1} strokeDasharray="2 4" opacity={0.7} />
              <circle cx={st.x} cy={st.y} r={5 * k} fill={ground} stroke={C.crit} strokeWidth={1} strokeDasharray="2 2" opacity={0.85} />
            </g>
          )
        })}
      </g>

      {/* ── LAYER 2 · shadows (stay close to the ground) ───────────────── */}
      <g style={{ ...parallax(1), pointerEvents: 'none' }} aria-hidden>
        {/* Links cast a soft shadow; it fades with the link when dimmed. */}
        {visibleLinks.map((l) => {
          if (l.state === 'down') return null
          const { pa, pb } = linkGeom(l)
          return (
            <line
              key={`ls-${l.a}-${l.b}`}
              x1={pa.x}
              y1={pa.y + 9}
              x2={pb.x}
              y2={pb.y + 9}
              stroke="#000"
              strokeWidth={4}
              strokeLinecap="round"
              filter={`url(#${uid}-soft)`}
              opacity={linkDim(l) ? 0.06 : 0.42}
              style={{ transition: `opacity var(--dur-state) ${ease}` }}
            />
          )
        })}
        {/* Hub shadow */}
        {!compact && <ellipse cx={CX} cy={CY + 40} rx={44} ry={10} fill="#000" opacity={0.45} filter={`url(#${uid}-blur)`} />}
        {/* Contact shadow under each peer: wider and fainter the higher it floats. */}
        {nodes.map((n, i) => {
          const p = seat(n, i)
          const h = height(n)
          return (
            <ellipse
              key={`sh-${n.id}`}
              cx={p.x}
              cy={p.y + 11 + h * 4}
              rx={(12 + h * 3.5) * k}
              ry={(3.5 + h * 1.2) * k}
              fill="#000"
              opacity={h === 0 ? 0.3 : 0.55 - h * 0.08}
              filter={`url(#${uid}-blur)`}
              style={{ transition: `cy var(--dur-move) ${ease}, rx var(--dur-move) ${ease}, ry var(--dur-move) ${ease}, opacity var(--dur-move) ${ease}` }}
            />
          )
        })}
      </g>

      {/* ── LAYER 3 · links ─────────────────────────────────────────────── */}
      <g style={parallax(3)}>
        {visibleLinks.map((l) => {
          const st = linkStyle[l.state as Exclude<LinkState, 'blocked'>]
          const { ia, ib, pa, pb } = linkGeom(l)
          const adjacent = focus !== null && (l.a === focus || l.b === focus)
          const dim = linkDim(l)
          const edge = Math.abs(ia - ib) === 1 || Math.abs(ia - ib) === nodes.length - 1
          const tPos = edge ? 0.5 : 0.3
          const lx = pa.x + (pb.x - pa.x) * tPos
          const ly = pa.y + (pb.y - pa.y) * tPos
          const tube = l.state === 'up'
          return (
            <g key={`${l.a}-${l.b}`} opacity={dim ? 0.14 : 1} style={{ transition: `opacity var(--dur-state) ${ease}` }}>
              {/* A live link is drawn as a rod: a wide dim sheath with a bright
                  core, which reads as a rounded, lit surface. */}
              {tube && <line x1={pa.x} y1={pa.y} x2={pb.x} y2={pb.y} stroke={C.ink} strokeOpacity={adjacent ? 0.22 : 0.1} strokeWidth={adjacent ? 5 : 4} strokeLinecap="round" aria-hidden style={{ transition: `stroke-width var(--dur-state) ${ease}, stroke-opacity var(--dur-state) ${ease}` }} />}
              <line
                x1={pa.x}
                y1={pa.y}
                x2={pb.x}
                y2={pb.y}
                stroke={st.stroke}
                strokeWidth={adjacent ? st.width + 0.5 : st.width}
                strokeDasharray={st.dash}
                strokeLinecap="round"
                opacity={adjacent ? 1 : st.opacity}
                className={l.state === 'degraded' ? 'drift' : undefined}
                style={{ transition: `opacity var(--dur-state) ${ease}` }}
              >
                <title>{`${l.a} ↔ ${l.b}: ${linkLabel[l.state]}${l.latencyMs !== null ? `, ${l.latencyMs} ms` : ''}`}</title>
              </line>
              {/* A signal travels along the focused peer's working links. */}
              {adjacent && l.state !== 'down' && (
                <line x1={pa.x} y1={pa.y} x2={pb.x} y2={pb.y} stroke={l.state === 'degraded' ? C.warn : C.ok} strokeWidth={2.5} strokeLinecap="round" className="signal" aria-hidden />
              )}
              {!compact && l.latencyMs !== null && (
                <text x={lx} y={ly} dy="0.35em" textAnchor="middle" fill={l.state === 'degraded' ? C.warn : C.ink} fontSize="12.5" fontFamily="var(--font-mono)" {...halo}>
                  {l.latencyMs} ms
                </text>
              )}
            </g>
          )
        })}

        {/* Vectors: signatures flow from signers into the quorum; challenges
            sent to unreachable peers went unanswered. */}
        {!compact &&
          nodes.map((n, i) => {
            const a = angleOf(i)
            if (n.signed) {
              const p0 = polar(R - 18, a)
              const p1 = polar(68, a)
              const lp = polar(108, a + 7)
              return (
                <g key={`vec-${n.id}`} aria-hidden opacity={focus && focus !== n.id ? 0.3 : 1} style={{ transition: `opacity var(--dur-state) ${ease}` }}>
                  <line x1={p0.x} y1={p0.y} x2={p1.x} y2={p1.y} stroke={C.ok} strokeWidth={1.5} markerEnd={`url(#${uid}-sig)`} />
                  <text x={lp.x} y={lp.y} dy="0.35em" textAnchor="middle" fill={C.ok} fontSize="11" fontFamily="var(--font-mono)" stroke={ground} strokeWidth={4} paintOrder="stroke">
                    signed
                  </text>
                </g>
              )
            }
            if (n.state === 'partitioned' || n.state === 'offline') {
              const p0 = polar(68, a)
              const p1 = polar(R - 20, a)
              const lp = polar(112, a + 9)
              return (
                <g key={`vec-${n.id}`} aria-hidden>
                  <line x1={p0.x} y1={p0.y} x2={p1.x} y2={p1.y} stroke={C.warn} strokeWidth={1.25} strokeDasharray="4 4" markerEnd={`url(#${uid}-chk)`} />
                  <text x={lp.x} y={lp.y} dy="0.35em" textAnchor="middle" fill={C.warn} fontSize="11" fontFamily="var(--font-mono)" stroke={ground} strokeWidth={4} paintOrder="stroke">
                    no reply
                  </text>
                </g>
              )
            }
            return null
          })}
      </g>

      {/* ── LAYER 4 · hub ──────────────────────────────────────────────── */}
      <g style={{ ...parallax(5), pointerEvents: 'none' }} aria-hidden>
        <circle cx={CX} cy={CY} r={compact ? 74 : 52} fill={`url(#${uid}-hub)`} stroke="rgb(255 255 255 / 0.09)" />
        {/* top-edge light on the hub disc */}
        <path d={arcPath(compact ? 73 : 51, 200, 340)} fill="none" stroke="rgb(255 255 255 / 0.18)" strokeWidth={1} strokeLinecap="round" />
        <text x={CX} y={CY + (compact ? 14 : 10)} textAnchor="middle" fill={C.ink} fontSize={compact ? 68 : 50} fontWeight={600} fontFamily="var(--font-display)" letterSpacing="-2">
          {signatures}
          <tspan fill={C.faint} fontWeight={400} fontSize={compact ? 40 : 28}>
            /{nodes.length}
          </tspan>
        </text>
        <text x={CX} y={CY + (compact ? 40 : 31)} textAnchor="middle" fill={met ? C.ok : C.warn} fontSize={compact ? 17 : 11.5} fontWeight={500} fontFamily="var(--font-sans)">
          {met ? `Threshold ${threshold} met` : `${threshold - signatures} more needed`}
        </text>
      </g>

      {/* ── LAYER 5 · peers (float highest) ────────────────────────────── */}
      <g style={parallax(8)}>
        {nodes.map((n, i) => {
          const a = angleOf(i)
          const q = n.state === 'quarantined'
          const p = seat(n, i)
          const lp = polar(q ? Q + 30 : D + 26, a)
          const cos = Math.cos(rad(a))
          const sin = Math.sin(rad(a))
          const anchor = cos > 0.3 ? 'start' : cos < -0.3 ? 'end' : 'middle'
          const ys = compact
            ? sin < -0.5
              ? [-6]
              : sin > 0.5
                ? [20]
                : [8]
            : sin < -0.5
              ? [-38, -20, -4]
              : sin > 0.5
                ? [12, 30, 46]
                : [-14, 4, 20]
          const color = stateColor[n.state]
          const filled = live(n)
          const selected = selectedId === n.id
          const isFocus = focus === n.id
          const h = height(n)
          const tone = q ? 'crit' : n.state === 'degraded' ? 'warn' : 'ok'
          const name = `${n.id}: ${n.caption}${n.signed ? ', signed the current epoch' : ''}`
          return (
            <g
              key={n.id}
              transform={`translate(${p.x.toFixed(2)} ${p.y.toFixed(2)})`}
              {...(interactive
                ? {
                    role: 'button',
                    tabIndex: 0,
                    'aria-pressed': selected,
                    'aria-label': name,
                    onClick: () => onSelect?.(n.id),
                    onKeyDown: (e: KeyboardEvent<SVGGElement>) => onKey(e, n.id),
                    onMouseEnter: () => setHover(n.id),
                    onMouseLeave: () => setHover(null),
                    onFocus: () => setHover(n.id),
                    onBlur: () => setHover(null),
                    className: 'cursor-pointer outline-none',
                  }
                : { 'aria-label': name, role: 'img' })}
            >
              <circle r={30} fill="transparent" />
              {/* The peer rises off its seat as it is hovered or selected. */}
              <g
                style={{
                  transform: `translateY(${-h * 3.5}px) scale(${selected ? 1.12 : interactive && isFocus ? 1.05 : 1})`,
                  transformBox: 'fill-box',
                  transformOrigin: 'center',
                  transition: `transform var(--dur-move) ${ease}`,
                }}
              >
                {/* selection: a soft glow and a fine ring */}
                <circle r={26 * k} fill={`url(#${uid}-glow)`} opacity={selected || (interactive && isFocus) ? 1 : 0} style={{ transition: `opacity var(--dur-state) ${ease}` }} />
                <circle
                  r={21 * k}
                  fill="none"
                  stroke={selected ? 'rgb(255 255 255 / 0.6)' : 'rgb(255 255 255 / 0.28)'}
                  strokeWidth={1.25}
                  opacity={selected || (interactive && isFocus) ? 1 : 0}
                  style={{ transition: `opacity var(--dur-state) ${ease}` }}
                />

                {/* seat: translucent disc, lit along its top edge */}
                <circle r={14 * k} fill={`url(#${uid}-plate)`} stroke="rgb(255 255 255 / 0.07)" />
                <path d={`M ${-11 * k} ${-8 * k} A ${14 * k} ${14 * k} 0 0 1 ${11 * k} ${-8 * k}`} fill="none" stroke="rgb(255 255 255 / 0.22)" strokeWidth={1} strokeLinecap="round" />
                <circle r={14 * k} fill="none" stroke={color} strokeOpacity={selected ? 0.75 : 0.32} strokeWidth={1.25} strokeDasharray={n.state === 'degraded' ? '3 3' : undefined} style={{ transition: `stroke-opacity var(--dur-state) ${ease}` }} />

                {q ? (
                  <>
                    <rect x={-8 * k} y={-8 * k} width={16 * k} height={16 * k} rx={4 * k} fill={`url(#${uid}-sphere-crit)`} />
                    <path d="M-3.2 -3.2 L3.2 3.2 M3.2 -3.2 L-3.2 3.2" transform={`scale(${k})`} stroke="#fff" strokeOpacity={0.92} strokeWidth={1.75} strokeLinecap="round" />
                  </>
                ) : filled ? (
                  <>
                    <circle r={8.5 * k} fill={`url(#${uid}-sphere-${tone})`} />
                    {/* specular highlight */}
                    <ellipse cx={-2.7 * k} cy={-3.3 * k} rx={2.9 * k} ry={1.9 * k} fill="#fff" opacity={0.6} filter={`url(#${uid}-spec)`} />
                  </>
                ) : (
                  <>
                    {/* unreachable: an empty socket, resting flat */}
                    <circle r={7.5 * k} fill={ground} stroke={color} strokeWidth={1.75 * k} strokeDasharray={n.state === 'partitioned' ? `${4.5 * k} ${3 * k}` : undefined} />
                    {n.state === 'offline' && <line x1={-4.5 * k} y1={4.5 * k} x2={4.5 * k} y2={-4.5 * k} stroke={color} strokeWidth={1.5} />}
                  </>
                )}
              </g>

              <g transform={`translate(${(lp.x - p.x).toFixed(2)} ${(lp.y - p.y).toFixed(2)})`}>
                <text
                  y={ys[0]}
                  textAnchor={anchor}
                  fill={C.ink}
                  fontSize={compact ? 28 : 18}
                  fontWeight={selected ? 650 : 500}
                  fontFamily="var(--font-mono)"
                  {...halo}
                >
                  {n.id}
                </text>
                {!compact && (
                  <text y={ys[1]} textAnchor={anchor} fill={n.state === 'healthy' ? C.muted : color} fontSize="12.5" fontWeight={500} fontFamily="var(--font-sans)" {...halo}>
                    {n.caption}
                  </text>
                )}
                {!compact && n.note && (
                  <text y={ys[2]} textAnchor={anchor} fill={C.faint} fontSize="12" fontFamily="var(--font-mono)" {...halo}>
                    {n.note}
                  </text>
                )}
              </g>
            </g>
          )
        })}
      </g>
    </svg>
  )
}

/** Key for the schematic — each swatch is drawn the way the schematic draws it. */
export function TopologyLegend() {
  const item = 'flex items-center gap-2.5'
  return (
    <ul className="flex flex-wrap gap-x-6 gap-y-2.5 text-[12.5px] text-muted">
      <li className={item}>
        <svg width="26" height="10" aria-hidden>
          <path d="M2 8 Q13 0 24 8" fill="none" stroke={C.ok} strokeWidth="3" strokeLinecap="round" />
        </svg>
        Signed this epoch
      </li>
      <li className={item}>
        <svg width="14" height="14" aria-hidden>
          <defs>
            <radialGradient id="lg-ok" cx="36%" cy="30%" r="78%">
              <stop offset="0%" stopColor="#fff" stopOpacity="0.75" />
              <stop offset="35%" stopColor={C.ok} />
              <stop offset="100%" stopColor="#06110f" />
            </radialGradient>
          </defs>
          <circle cx="7" cy="7" r="5.5" fill="url(#lg-ok)" />
        </svg>
        Verified · reachable
      </li>
      <li className={item}>
        <svg width="14" height="14" aria-hidden>
          <circle cx="7" cy="7" r="5" fill={C.canvas} stroke={C.warn} strokeWidth="1.75" strokeDasharray="3 2" />
        </svg>
        Unreachable
      </li>
      <li className={item}>
        <svg width="14" height="14" aria-hidden>
          <rect x="1.5" y="1.5" width="11" height="11" rx="3" fill={C.crit} />
          <path d="M4.8 4.8 L9.2 9.2 M9.2 4.8 L4.8 9.2" stroke="#fff" strokeWidth="1.4" strokeLinecap="round" />
        </svg>
        Quarantined · ejected
      </li>
      <li className={item}>
        <svg width="24" height="8" aria-hidden>
          <line x1="2" y1="4" x2="22" y2="4" stroke={C.ink} strokeOpacity="0.12" strokeWidth="4" strokeLinecap="round" />
          <line x1="2" y1="4" x2="22" y2="4" stroke={C.ink} strokeOpacity="0.6" strokeWidth="1.25" strokeLinecap="round" />
        </svg>
        Link · latency
      </li>
      <li className={item}>
        <svg width="24" height="8" aria-hidden>
          <line x1="1" y1="4" x2="23" y2="4" stroke={C.warn} strokeWidth="1.25" strokeDasharray="6 4" />
        </svg>
        Degraded
      </li>
      <li className={item}>
        <svg width="24" height="8" aria-hidden>
          <line x1="1" y1="4" x2="23" y2="4" stroke={C.faint} strokeWidth="1.5" strokeDasharray="1 5" strokeLinecap="round" />
        </svg>
        Down
      </li>
    </ul>
  )
}
