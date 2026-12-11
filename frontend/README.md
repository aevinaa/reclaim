# RECLAIM operator console

React 19, TypeScript, Vite 8, Tailwind CSS 4, React Router, Lucide. In production the console is a static bundle (`dist/`) served by the gateway on `https://127.0.0.1:8443`; it talks only to the same origin (`/auth/*`, `/api/v2/*`, see [docs/API.md](../docs/API.md)).

```bash
npm ci
npm run build            # type-check + production build to dist/ (served by the gateway)
npm run dev              # development server on http://127.0.0.1:5173, proxying /api and /auth to
                         # RECLAIM_GATEWAY (default https://127.0.0.1:8443) — a running gateway is required
npm run lint             # ESLint: no test/fixture imports, no browser storage, hooks rules
npm test                 # Vitest unit tests (tests/unit)
npm run check:fixtures   # no fixture code or canary in src/ or dist/
npm run e2e              # Playwright against the real system (tests/e2e/README.md)
```

| Path | Contents |
|---|---|
| `src/api/` | the only code that talks to the backend: client (CSRF, 401 handling), typed gateway calls, session, live data (SSE + polling, STALE after 10 s) |
| `src/pages/` | Login, Overview, Peer Network, Incidents, Recovery, Security (capsules, audit verification, checkpoints, log), Lab |
| `src/components/` | shell, signing flow (request block → `reclaim sign` → signature block), UI primitives |
| `src/lib/` | formatting and event classification |

There is no mock or sample data. Every value comes from the backend and carries an "as of" time; on a failed refresh the old value stays only when labelled STALE, and actions that depend on it are disabled. Session data is held in memory only (nothing in `localStorage`). The console never decides authorization: buttons follow the session's permissions, and every service re-checks them.

## Visual design (Version 5) and the network background

The console uses the Version 5 black/cyan design: Orbitron and Rajdhani (self-hosted via `@fontsource`), and an animated network mesh behind every page (`src/components/NetworkBackground.tsx`).

- The mesh is **Vanta NET 0.5.24 on Three.js r134**, installed from npm and loaded lazily as separate chunks served by the gateway. They are not loaded from a CDN: the gateway's Content-Security-Policy allows scripts, styles and fonts only from `'self'`.
- Its intensity is one variable: `--rc-mesh-opacity` in `src/index.css` (default `.15`). Only the background layer is dimmed; text and panels keep full opacity.
- If the chunks fail to load, WebGL is unavailable, or the user prefers reduced motion, a static mesh image (`public/network-mesh.svg`) is shown at the same opacity. The background never receives pointer events.
