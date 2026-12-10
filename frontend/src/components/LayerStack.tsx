import { useId } from 'react'
import type { ReactNode } from 'react'

/*
 * Isometric stack of translucent planes with a lit crimson core layer and
 * an icon floating on it. The visual signature of RECLAIM: layers of trust
 * (capsule, epoch, quorum) around one protected identity.
 *
 * `state` changes the core layer: 'active' glows crimson, 'idle' is dim
 * glass, 'alert' adds a pulsing outer edge. It is decoration driven by real
 * status passed in by the page, never a status of its own.
 */
export function LayerStack({
  icon,
  state = 'active',
  size = 320,
  frame = false,
  label,
}: {
  icon: ReactNode
  state?: 'active' | 'idle' | 'alert'
  size?: number
  /** Dashed bounding frame with corner nodes (hero variant). */
  frame?: boolean
  label: string
}) {
  const id = useId().replace(/:/g, '')
  const w = 320
  const h = 300
  // One rhombus: centre (cx, cy), half-width a, half-height b.
  const rh = (cy: number, a = 112, b = 56, cx = 160) => `M ${cx} ${cy - b} L ${cx + a} ${cy} L ${cx} ${cy + b} L ${cx - a} ${cy} Z`
  const core = state === 'idle' ? `url(#${id}-glass)` : `url(#${id}-core)`
  return (
    <svg role="img" aria-label={label} viewBox={`0 0 ${w} ${h}`} width={size} height={(size * h) / w} className="max-w-full overflow-visible">
      <defs>
        <linearGradient id={`${id}-glass`} x1="0" y1="0" x2="1" y2="1">
          <stop offset="0%" stopColor="#ffffff" stopOpacity="0.09" />
          <stop offset="100%" stopColor="#ffffff" stopOpacity="0.015" />
        </linearGradient>
        <linearGradient id={`${id}-core`} x1="0" y1="0" x2="1" y2="1">
          <stop offset="0%" stopColor="#f0606a" stopOpacity="0.95" />
          <stop offset="55%" stopColor="#b52c3a" stopOpacity="0.9" />
          <stop offset="100%" stopColor="#5e1520" stopOpacity="0.95" />
        </linearGradient>
        <linearGradient id={`${id}-edge`} x1="0" y1="0" x2="1" y2="0">
          <stop offset="0%" stopColor="#ffffff" stopOpacity="0.05" />
          <stop offset="50%" stopColor="#ffffff" stopOpacity="0.35" />
          <stop offset="100%" stopColor="#ffffff" stopOpacity="0.05" />
        </linearGradient>
        <radialGradient id={`${id}-glow`} cx="50%" cy="50%" r="50%">
          <stop offset="0%" stopColor="#e0444f" stopOpacity={state === 'idle' ? 0.12 : 0.45} />
          <stop offset="100%" stopColor="#e0444f" stopOpacity="0" />
        </radialGradient>
        <filter id={`${id}-blur`} x="-50%" y="-50%" width="200%" height="200%">
          <feGaussianBlur stdDeviation="14" />
        </filter>
      </defs>

      {/* glow beneath the core */}
      <ellipse cx="160" cy="160" rx="150" ry="70" fill={`url(#${id}-glow)`} filter={`url(#${id}-blur)`} />

      {frame && (
        <g stroke="rgb(255 255 255 / 0.28)" strokeDasharray="3 5" fill="none">
          <path d="M 60 60 L 60 230 M 260 60 L 260 230" />
          {[
            [60, 60],
            [260, 60],
            [60, 230],
            [260, 230],
          ].map(([x, y]) => (
            <circle key={`${x}${y}`} cx={x} cy={y} r="3" fill="#f1edea" stroke="none" />
          ))}
        </g>
      )}

      <g className="float">
        {/* bottom plane */}
        <path d={rh(214)} fill={`url(#${id}-glass)`} stroke="rgb(255 255 255 / 0.14)" />
        {/* core plane: a slab with a visible front edge */}
        <path d={`M 48 152 L 160 208 L 272 152 L 272 160 L 160 216 L 48 160 Z`} fill="#4a1019" opacity={state === 'idle' ? 0.35 : 0.9} />
        <path d={rh(152)} fill={core} stroke={state === 'idle' ? 'rgb(255 255 255 / 0.16)' : 'rgb(255 150 155 / 0.55)'} />
        {state === 'alert' && <path d={rh(152, 122, 61)} fill="none" stroke="#e0444f" strokeOpacity="0.7" className="pulse-soft" />}
        <path d={`M 48 152 L 160 96`} stroke={`url(#${id}-edge)`} strokeWidth="1" />
        {/* top plane */}
        <path d={rh(92)} fill={`url(#${id}-glass)`} stroke="rgb(255 255 255 / 0.18)" />
        {/* icon floating on the core */}
        <foreignObject x="132" y="122" width="56" height="56">
          <div className="flex h-full w-full items-center justify-center text-[#ffe9ea] [filter:drop-shadow(0_4px_10px_rgb(0_0_0/0.5))]">{icon}</div>
        </foreignObject>
      </g>
    </svg>
  )
}
