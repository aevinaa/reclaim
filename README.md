# RECLAIM — Identity Recovery Console + PhoenixMesh backend

RECLAIM is a new operator console for the **PhoenixMesh** backend (decentralized
recovery for a compromised IAM). Every value it shows comes from the running
backend, and every button calls a real backend endpoint. It contains no mock
data.

```
reclaim/
├── backend/            PhoenixMesh (your cloud-p2p project, unchanged — see "Backend changes")
├── frontend/           The new RECLAIM console (React + TypeScript + Vite + Tailwind)
├── scripts/
│   └── start-backend.sh  Linux/macOS launcher (same services and ports as the Windows one)
├── tests/integration/  Live browser test: UI checked against the real API
└── docs/
    ├── FEATURES.md        What each page shows and which endpoint it uses
    ├── API_INTEGRATION.md Endpoint ↔ UI map, request/response handling
    ├── LIMITATIONS.md     Unsupported operations and known gaps
    └── TESTING.md         What was tested, how, and the exact results
```

## Requirements

| Tool | Version | For |
|---|---|---|
| Go | **1.26.6+** (from `backend/go.mod`) | the backend |
| Node.js | 20.19+ or 22.12+ | the frontend |
| Docker (optional) | Compose v2 | the containerised backend with PostgreSQL and OPA |
| Ollama (optional) | with `llama3.2:3b` | the AI analyst panel |

## 1. Start the backend

Pick **one** of these options.

**Windows (no Docker)** uses your existing launcher:

```powershell
cd backend
powershell -ExecutionPolicy Bypass -File scripts\start-local.ps1 -WithoutAnalyst
```

- Leave out `-WithoutAnalyst` if Ollama is running with `llama3.2:3b`.
- Stop the backend with `scripts\stop-local.ps1`.

**Linux / macOS (no Docker):**

```bash
scripts/start-backend.sh            # automatic recovery ON (backend default)
scripts/start-backend.sh --manual   # automatic recovery OFF, so you cast votes yourself
scripts/start-backend.sh stop
```

**Docker Compose** (adds PostgreSQL and OPA):

```bash
cd backend
docker compose up --build
```

Compose publishes the coordinator on **8080** and payment-api on **8082**, not 8200/8202. Set the frontend `.env` to match (see step 2).

Ports used by the local launchers:

| Service | Port |
|---|---|
| coordinator | 8200 |
| normal-iam | 8201 |
| payment-api | 8202 |
| ledger | 8203 |
| peers 1–5 | 8211–8215 (HTTP) and 8311–8315 (libp2p) |

Check the coordinator: `curl http://127.0.0.1:8200/healthz` → `{"status":"ok"}`.

## 2. Configure and start the frontend

```bash
cd frontend
cp .env.example .env        # Windows: copy .env.example .env
npm install
npm run dev                 # http://127.0.0.1:5173
```

`.env` contains backend URLs only, and no secrets:

| Variable | Local launchers | Docker Compose |
|---|---|---|
| `VITE_COORDINATOR_URL` | `http://127.0.0.1:8200` | `http://127.0.0.1:8080` |
| `VITE_PAYMENT_URL` | `http://127.0.0.1:8202` | `http://127.0.0.1:8082` |
| `VITE_POLL_INTERVAL_MS` | `3000` | `3000` |

Production build:

```bash
npm run build      # type-checks, then writes dist/
npm run preview    # serves dist/ at http://127.0.0.1:4173
```

Vite reads `.env` at build time, so rebuild after changing it.

The console handles missing pieces explicitly:
- If `VITE_COORDINATOR_URL` is missing, it shows a configuration screen.
- If the coordinator is unreachable, it shows an "unavailable" screen and retries automatically.
- If the coordinator stops while you are using it, a banner says so, actions are disabled, and the last real response stays on screen, labelled with its time.

It never falls back to sample data.

## 3. Try a recovery

1. **Recovery → Request recovery.** The coordinator opens an epoch for voting.
2. **Request** a signature from three peers. Each peer checks the authorization and signs it, and the coordinator verifies the signature. After the third, the epoch becomes **ACTIVE**.
3. **Simulation → IAM compromise.** Wait about 15 s (payment-api caches its normal token), then go to **Recovery → Run payment**. The ledger accepts a credential issued by the recovery epoch.
4. **Audit → Verify chain.** The coordinator re-verifies every hash and signature.
5. **Simulation → Reset environment** to start over.

With automatic recovery on (the backend default), step 3 alone triggers declaration and voting. You can turn it off on the Recovery page.

## Backend changes

**None.** `backend/` is your uploaded `cloud-p2p` folder, byte-for-byte, except:
- `bin/phoenix.exe` was removed. It is a stale build that the launchers rebuild.
- `logs/` was removed. It holds runtime logs.

No API contract, cryptographic check, quorum rule, eligibility check or production guard was changed. The integration needed no backend change: the coordinator already sends `Access-Control-Allow-Origin: *`.

The old Next.js dashboard is still in `backend/dashboard/`, untouched. The new console replaces it but does not delete it.

Two things to know about your backend files:
- 35 of the 60 `.go` files have Windows (CRLF) line endings. This is harmless; normalising them shows no other formatting differences. Git's `core.autocrlf` explains it.
- The `phoenixmesh-batch*.patch` files are already applied in the working tree. They are kept for reference.

## Read next

- `docs/LIMITATIONS.md` describes what the backend cannot do (for example, there is no authentication on `/api`, and the browser console can't be used in mTLS mode).
- `docs/TESTING.md` lists exactly what was run.
