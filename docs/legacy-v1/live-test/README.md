# Live integration test

`test_live.py` drives the built console in Chrome against a running backend
and compares what the page shows with the backend's own API responses.

1. Start the backend with automatic recovery off:
   - Linux/macOS: `scripts/start-backend.sh --manual`
   - Windows: `$env:PHOENIX_AUTO_RECOVERY='false'`, then `backend\scripts\start-local.ps1 -WithoutAnalyst`
2. Build and serve the frontend: `cd frontend && npm run build && npm run preview`.
3. Install the test dependencies: `pip install playwright && playwright install chromium`.
4. Run the test: `python3 tests/integration/test_live.py`.

The test changes backend state: it declares, votes, burns, injects faults and
finally resets. Point it only at a local demo backend.

Environment variables:

| Variable | Default | Purpose |
|---|---|---|
| `FRONTEND` | `http://127.0.0.1:4173` | Where the console is served |
| `COORDINATOR` | `http://127.0.0.1:8200` | Coordinator URL |
| `PAYMENT` | `http://127.0.0.1:8202` | payment-api URL |
| `CHROME` | (none) | Path to a Chrome/Chromium executable |
| `SHOTS` | (none) | Folder for screenshots |
| `STOP_CMD` | (none) | Shell command that stops the coordinator; set it together with `START_CMD` |
| `START_CMD` | (none) | Shell command that starts it again; enables the outage check |

The run takes about two minutes and includes a 16 s wait for payment-api's
normal token to expire.
