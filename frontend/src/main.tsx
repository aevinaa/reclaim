import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import '@fontsource-variable/inter'
// Version 5 typefaces, self-hosted: the gateway's CSP allows fonts and styles only from 'self'.
import '@fontsource/orbitron/latin-400.css'
import '@fontsource/orbitron/latin-500.css'
import '@fontsource/orbitron/latin-600.css'
import '@fontsource/rajdhani/latin-400.css'
import '@fontsource/rajdhani/latin-500.css'
import '@fontsource/rajdhani/latin-600.css'
import '@fontsource/rajdhani/latin-700.css'
import './index.css'
import { App } from './App'

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <App />
  </StrictMode>,
)
