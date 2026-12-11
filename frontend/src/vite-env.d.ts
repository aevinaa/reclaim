/// <reference types="vite/client" />

// Vanta ships an untyped UMD bundle; it is only called through NetworkBackground.
declare module 'vanta/dist/vanta.net.min.js' {
  const factory: unknown
  export default factory
}

// three r134 ships without type declarations; it is only passed through to Vanta.
declare module 'three'
