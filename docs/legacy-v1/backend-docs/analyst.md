# Local LLM analyst

The analyst uses Ollama's `llama3.2:3b` model to explain verified peer evidence and recommend a response. Cryptographic policy supplies the evidence classification. The model does not choose signers, change peer status, approve credentials, or lower quorum.

## Start and inspect

Run Ollama with `llama3.2:3b` installed (`ollama pull llama3.2:3b` if it is missing). Then launch the Windows backend:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/start-local.ps1 -Restart
```

The launcher checks the Ollama endpoint and model before restarting services. By default it uses `http://127.0.0.1:11434` and `llama3.2:3b`. Override them with `-OllamaUrl` and `-OllamaModel`, or the `OLLAMA_URL` and `OLLAMA_MODEL` process environment variables. `-WithoutAnalyst` explicitly opts out; `-DisableLab` disables the signed-equivocation control. Restarting discards in-memory demo state. `scripts/stop-local.ps1` stops only backend executables belonging to this workspace and leaves Ollama and the dashboard running.

Start the dashboard in another terminal with `powershell -ExecutionPolicy Bypass -File scripts/start-dashboard.ps1`, then open `http://127.0.0.1:3000` and select **Trust & AI**. Five evidence cards show the policy's current observations; five analyst cards show the model's explanations and recommendations once inference completes.

Compose forwards its coordinator to host Ollama at `http://host.docker.internal:11434`, with an optional `OLLAMA_URL` override. Docker must be able to reach that endpoint; the local Windows launcher talks to loopback directly. Compose-published demo ports bind only to `127.0.0.1`. The Compose file has been configuration-validated, but a running Docker daemon is needed to validate PostgreSQL, OPA, container startup, and host-Ollama reachability together.

## What reaches the model

For each of the five registered peers, the request includes only `peer_id`, `verified_evidence`, `policy_status`, and a classification computed from those fields. Private keys, bearer tokens, raw signed messages, proof hashes, and free-form peer text are excluded.

| Evidence | Classification |
|---|---|
| Fresh eligible proof and verified membership status | `TRUSTED_FOR_PARTICIPATION` |
| Verified contradictory signatures for one challenge | `COMPROMISE_EVIDENCE` |
| Unreachable, rejected proof, or otherwise ineligible | `UNKNOWN` |

The model must copy the peer ID and classification, then produce its own short explanation and recommendation. Server validation rejects contradictory classifications, invented or duplicate peers, omissions, unexpected fields, empty explanations, malformed JSON and truncated generation. React renders model text as escaped text.

Requests use [Ollama structured outputs](https://docs.ollama.com/capabilities/structured-outputs) with an exact assessment count and bounded fields. The request is non-streaming, has a 90-second deadline, and retains the model in memory for ten minutes. Evidence changes are checked every three seconds; unchanged evidence reuses its accepted assessment. Model latency is displayed alongside the evidence and generation timestamps.

## Status and failure behavior

- `WAITING`: configured, waiting for the first peer proofs.
- `ANALYZING`: a real Ollama request is in progress.
- `READY`: all five assessments were accepted for the current evidence.
- `STALE`: peer evidence changed. Old assessments are marked out of date; an obsolete in-flight result is discarded.
- `UNAVAILABLE`: inference or validation failed. The reason is visible, and the next check retries. Any prior accepted report remains identifiable as an older snapshot.
- `DISABLED`: explicitly not configured/enabled.

An Ollama outage never stops deterministic challenge verification, quarantine, signer replacement, quorum enforcement or epoch revocation. Model advice can still be imperfect and must be interpreted alongside the evidence desk.

## Repeatable verification

```powershell
# Running local stack: read-only readiness checks, including real model output.
powershell -ExecutionPolicy Bypass -File scripts/verify-local.ps1 -RequireAnalyst

# Exercise demo recovery/fault controls, then restore healthy state.
powershell -ExecutionPolicy Bypass -File scripts/verify-local.ps1 -ExerciseRecovery -RequireAnalyst

# Dashboard component states and model-text escaping.
cd dashboard
npm run test:analyst
npm run test:analyst:live
```

The full smoke test covers normal IAM payment, loss of trust, denied 2-of-5 recovery, successful 3-of-5 recovery, replay/rogue rejection, actual privilege-policy rejection, tampered workload rejection, three-peer partition/safe mode, restoration, epoch burn, signed equivocation, the model's corresponding explanation, and audit verification. Its cleanup restores peer processes and the original automatic-recovery setting.

Go tests exercise malformed output, omitted/duplicate/unknown peers, contradictory classifications, cancellation, Ollama failure, unchanged-evidence caching, and evidence changes during inference. The optional `TestLiveOllamaAnalyst` runs real inference when `PHOENIX_TEST_OLLAMA_URL` is set; ordinary tests require no Ollama service.

Component-output tests render the actual dashboard component with live API data. They do not constitute browser interaction, layout, or screenshot verification.
