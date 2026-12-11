import { useEffect, useRef, useState } from 'react'

/**
 * Full-viewport animated wireframe network behind every RECLAIM page (Version 5 design).
 *
 * Three.js r134 and Vanta NET 0.5.24 are bundled from npm and loaded lazily as
 * separate chunks served by the gateway itself. They are deliberately NOT loaded
 * from a CDN: the gateway's Content-Security-Policy allows scripts only from
 * 'self', so CDN scripts would be blocked in production (and would be a
 * supply-chain dependency for a security console).
 *
 * Failure handling: if the chunks fail to load, WebGL is unavailable, Vanta
 * throws, or the user prefers reduced motion, the static mesh image
 * (/network-mesh.svg) stays visible instead. The layer is aria-hidden, sits
 * behind the content (z-index -1) and never receives pointer events.
 */
type Effect = { destroy: () => void }
type NetFactory = (options: Record<string, unknown>) => Effect

function webglAvailable(): boolean {
  try {
    const c = document.createElement('canvas')
    return !!(c.getContext('webgl2') || c.getContext('webgl'))
  } catch {
    return false
  }
}

async function loadNet(): Promise<{ NET: NetFactory; THREE: unknown }> {
  const THREE = await import('three')
  // Vanta's UMD build looks for THREE on window while it registers the effect.
  ;(window as unknown as { THREE?: unknown }).THREE = THREE
  const mod = (await import('vanta/dist/vanta.net.min.js')) as { default?: unknown }
  const d = mod.default as { default?: unknown } | NetFactory | undefined
  const NET =
    (typeof d === 'function' ? d : undefined) ??
    (d && typeof d === 'object' && typeof d.default === 'function' ? (d.default as NetFactory) : undefined) ??
    (window as unknown as { VANTA?: { NET?: NetFactory } }).VANTA?.NET
  if (!NET) throw new Error('Vanta NET not available')
  return { NET, THREE }
}

export function NetworkBackground() {
  const host = useRef<HTMLDivElement>(null)
  const [animated, setAnimated] = useState(false)

  useEffect(() => {
    let effect: Effect | undefined
    let cancelled = false
    const reduced = window.matchMedia?.('(prefers-reduced-motion: reduce)').matches
    if (reduced || !webglAvailable()) return // static mesh only

    loadNet()
      .then(({ NET, THREE }) => {
        if (cancelled || !host.current) return
        effect = NET({
          el: host.current,
          THREE,
          color: 0x00dfe0,
          backgroundColor: 0x030609,
          points: 15,
          maxDistance: 23,
          spacing: 16,
          showDots: true,
          mouseControls: false,
          touchControls: false,
          gyroControls: false,
          scale: 1,
          scaleMobile: 1,
        })
        setAnimated(true)
      })
      .catch(() => {
        // Chunk load failure, no WebGL context, or a Vanta error: keep the static mesh.
        setAnimated(false)
      })

    return () => {
      cancelled = true
      try {
        effect?.destroy()
      } catch {
        /* already torn down */
      }
    }
  }, [])

  return (
    <>
      <div className={`rc-network-fallback ${animated ? 'is-hidden' : ''}`} aria-hidden="true" />
      <div ref={host} className="rc-network-background" aria-hidden="true" />
    </>
  )
}
