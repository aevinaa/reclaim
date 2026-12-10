import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'

// Backend URLs are NOT configured here. They come from VITE_COORDINATOR_URL
// and VITE_PAYMENT_URL (see .env.example), read in src/api/config.ts.
export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: { host: '127.0.0.1', port: 5173 },
  preview: { host: '127.0.0.1', port: 4173 },
})
