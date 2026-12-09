import { useLayoutEffect, useState } from 'react'
import type { RefObject } from 'react'

/**
 * Measures the element inside `container` that matches `selector` so a single
 * highlight can glide to it (sidebar navigation, scenario index). Re-measures
 * when `key` changes and when the container resizes.
 */
export function useGlide(container: RefObject<HTMLElement | null>, selector: string, key: unknown) {
  const [mark, setMark] = useState<{ top: number; height: number } | null>(null)
  useLayoutEffect(() => {
    const el = container.current
    if (!el) return
    const measure = () => {
      const t = el.querySelector<HTMLElement>(selector)
      setMark(t ? { top: t.offsetTop, height: t.offsetHeight } : null)
    }
    measure()
    const ro = new ResizeObserver(measure)
    ro.observe(el)
    return () => ro.disconnect()
  }, [container, selector, key])
  return mark
}
