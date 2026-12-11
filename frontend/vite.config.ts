import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'

// The console is served by the operator gateway (same origin). In development the
// Vite server proxies /api and /auth to the gateway, so cookies, CSRF and the
// gateway's security checks apply exactly as in production.
const gateway = process.env.RECLAIM_GATEWAY ?? 'https://127.0.0.1:8443'

export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: {
    host: '127.0.0.1',
    port: 5173,
    proxy: {
      '/api': { target: gateway, secure: false, changeOrigin: false, headers: { Origin: gateway } },
      '/auth': { target: gateway, secure: false, changeOrigin: false, headers: { Origin: gateway } },
    },
  },
  preview: { host: '127.0.0.1', port: 4173 },
  build: { sourcemap: false },
})
