import type { CSSProperties } from 'react'

/**
 * Transform for a layer that sits `depth` px above the page (negative values
 * recede). Reads the --px/--py pointer properties published by DepthStage;
 * outside a DepthStage both are 0 and the layer stays put.
 */
export function parallax(depth: number): CSSProperties {
  return { transform: `translate(calc(var(--px, 0) * ${depth}px), calc(var(--py, 0) * ${depth}px))` }
}
