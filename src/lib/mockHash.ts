/**
 * Deterministic, NON-cryptographic hex generator used only to give mock
 * records stable, realistic-looking hashes and keys. It provides no security
 * and must never be used for real hashing or signing.
 */
export function mockHash(seed: string, length = 64): string {
  let out = ''
  let h = 0x811c9dc5
  for (let round = 0; out.length < length; round++) {
    for (const ch of `${seed}:${round}`) {
      h ^= ch.charCodeAt(0)
      h = Math.imul(h, 0x01000193) >>> 0
    }
    out += h.toString(16).padStart(8, '0')
  }
  return out.slice(0, length)
}

/** Shortens a long hex string to "abcd12…ef90". */
export function shortHash(hex: string, head = 8, tail = 4): string {
  if (hex.length <= head + tail + 1) return hex
  return `${hex.slice(0, head)}…${hex.slice(-tail)}`
}
