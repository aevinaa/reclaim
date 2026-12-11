# Demonstrating RECLAIM

A 20-minute demonstration on one laptop, using the local profile. Every effect you show is real (real processes, real signatures, real ledger transactions). Lab mode adds clearly labelled simulations on top; it never replaces a real mechanism.

> **Lab mode is for demonstrations and tests only (RR13).** It is off by default. When it is on, the console shows a permanent LAB MODE banner, every simulated effect is marked `SIMULATED` in state, audit and API, and every lab action is audited. Never run lab mode on a deployment where a real incident might happen: simulated noise during a real incident is a residual risk the design accepts only because lab mode is off by default.

## Preparation (once)

Follow the README to build, `reclaim init`, create the three operator keys (`--home .reclaim-alice` etc.), enrol alice, bob, carol and dave, and create the capsule. Then:

```
scripts/start-local.sh --lab                                    # Linux/macOS
powershell -ExecutionPolicy Bypass -File scripts\start-local.ps1 -Lab   # Windows
```

Open three browser windows (or profiles) on `https://127.0.0.1:8443` and log in as alice, bob and carol. Keep three terminals ready for `reclaim sign` with each operator's `--home`.

## Script

| # | Show | How | Point to make |
|---|---|---|---|
| 1 | Five independent peers | Peer Network page | Links count only when both ends confirmed them in signed gossip |
| 2 | The threat is real | `reclaim fault steal-iam-key --dir deploy` → **ACCEPTED** | A stolen IAM key mints tokens that look perfectly valid (RR1: nothing stops it until someone declares it) |
| 3 | Stop trusting the key | carol: Incidents → issuer trust → declare compromised → sign in her terminal | `DISTRUST PENDING` → `DISTRUSTED`, with the ledger's receipt. Repeat step 2: **REJECTED**, whatever the token's issue time |
| 4 | Two people | alice declares a recovery and signs; alice tries to approve → refused; bob approves after comparing the short code with alice | No single person, and no administrator, can start a recovery alone |
| 5 | Quorum | Recovery page | Each peer verifies everything itself; three signatures make the epoch ACTIVE |
| 6 | Scoped, short-lived credential | alice: Payment test | One real ledger transaction with a 120-s, certificate-bound credential; the ledger re-checks votes, scope and peer status on every request |
| 7 | Revocation with a precise answer | alice: Revoke (signed) | `PENDING` → `EFFECTIVE AT LEDGER` with `fence_txn_seq`: everything before stands, nothing after commits. Revocation is eventual and not retroactive — the console says so |
| 8 | Real failure | `reclaim fault kill peer-3 --dir deploy`, then `reclaim fault partition peer-4,peer-5 --dir deploy` | 4/5 still works; at 2 reachable peers the console shows SAFE MODE and nothing can be authorized. `fault heal` and `fault start peer-3` bring it back |
| 9 | Tamper-evident audit | dave: Security → Verify chain → VALID; export; `reclaim audit verify export.json --dir deploy`; delete one event from a copy → INVALID | The verdict does not depend on trusting the coordinator |
| 10 | Labelled simulations | carol: Lab page → e.g. *rogue-peer*, *tamper-workload*, *excess-privilege* | Only the **input** is simulated; the system's reaction (refusal, quarantine, alert) is the real code path. Every effect carries `SIMULATED` |

The **Byzantine double-vote** scenario needs a lab build (`RECLAIM_BUILD_TAGS=lab scripts/start-local.sh --lab`), because release binaries contain no code that lets a peer skip its voting rules. With it, the *byzantine-equivocation* scenario shows the honest peers producing an equivocation proof, quarantining the peer and revoking both epochs.

## Resetting

`Lab → reset` clears only simulated inputs; it never changes membership, quarantine or revocations. For a completely fresh demo, stop everything and move `deploy/` away (it holds all keys and state), then `reclaim init` again.
