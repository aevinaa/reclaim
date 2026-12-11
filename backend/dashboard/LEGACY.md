# LEGACY — v1 Next.js dashboard

This directory is the v1 "trust console" built with Next.js. It talks to the **v1** API (`/api/state`, `/api/actions`) that no longer exists, and nothing on the `security-architecture-hardening` branch builds or starts it: not `docker-compose.yml`, not the `Dockerfile`, not `scripts/start-local.*`, not CI (checklist A8).

The v2 operator console is `frontend/`, served by the gateway. This directory is kept, unchanged, for reference only.
