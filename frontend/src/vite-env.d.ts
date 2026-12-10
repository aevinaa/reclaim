/// <reference types="vite/client" />

interface ImportMetaEnv {
  readonly VITE_COORDINATOR_URL?: string
  readonly VITE_PAYMENT_URL?: string
  readonly VITE_POLL_INTERVAL_MS?: string
}

interface ImportMeta {
  readonly env: ImportMetaEnv
}
