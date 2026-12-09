import { useRef } from 'react'
import type { CSSProperties, PointerEvent, ReactNode } from 'react'
import { useMediaQuery } from '../lib/useMediaQuery'

/**
 * Depth stage for the peer network. The drawing itself stays flat and
 * square-on (no tilted plane), so labels and geometry stay true. Instead,
 * the stage publishes the pointer position as two CSS custom properties,
 * --px and --py (-0.5 … 0.5). Layers inside the schematic translate by
 * different amounts against them, which reads as parallax depth: the
 * background recedes, links sit in the middle, peers float above their
 * shadows.
 *
 * The properties are registered in index.css, so the browser interpolates
 * them and the movement eases rather than jumps. Nothing moves on touch
 * screens or with reduced motion.
 */
export function DepthStage({ children, className = '' }: { children: ReactNode; className?: string }) {
  const ref = useRef<HTMLDivElement>(null)
  const reduce = useMediaQuery('(prefers-reduced-motion: reduce)')
  const fine = useMediaQuery('(pointer: fine)')
  const active = fine && !reduce

  // Written straight to the element's style: no React re-render per move.
  const set = (x: number, y: number) => {
    ref.current?.style.setProperty('--px', x.toFixed(3))
    ref.current?.style.setProperty('--py', y.toFixed(3))
  }
  const onMove = (e: PointerEvent<HTMLDivElement>) => {
    if (!active || !ref.current) return
    const r = ref.current.getBoundingClientRect()
    set((e.clientX - r.left) / r.width - 0.5, (e.clientY - r.top) / r.height - 0.5)
  }

  const style: CSSProperties = { transition: '--px 900ms var(--ease-out), --py 900ms var(--ease-out)' }
  return (
    <div ref={ref} onPointerMove={onMove} onPointerLeave={() => set(0, 0)} style={style} className={`relative ${className}`}>
      {children}
    </div>
  )
}
