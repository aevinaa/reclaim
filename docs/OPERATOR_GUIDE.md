# Operator guide

For the people who log in to the RECLAIM console and sign with `reclaim sign`. Read [SECURITY.md](../SECURITY.md) once; this guide tells you what to do and what to check.

## 1. Roles and permissions

Roles come **only** from the EA-signed operator directory. The console shows a button only when your session has the permission, but every service re-checks it from its own copy of the directory: hiding or showing a button changes nothing.

| Permission | SystemAdministrator | SecurityAnalyst | RecoveryOperator | RecoveryApprover | Auditor |
|---|:-:|:-:|:-:|:-:|:-:|
| incident:view, peer:view | ✓ | ✓ | ✓ | ✓ | ✓ |
| audit:read | ✓ | ✓ | ✓ | ✓ | ✓ |
| audit:verify | ✓ | ✓ | | | ✓ |
| incident:declare | | ✓ | ✓ | | |
| recovery:initiate (request recovery in a declaration) | | | ✓ | | |
| recovery:approve / reject | | | | ✓ | |
| recovery:revoke | | ✓ | ✓ | ✓ | |
| issuer:declare-compromise | | ✓ | | | |
| payment:test | | ✓ | ✓ | | |
| simulation:run (lab mode only) | ✓ | ✓ | | | |
| peer:manage, policy:manage (EA documents, offline) | ✓ | | | | |

Rules enforced everywhere (coordinator, peers, ledger, policy):

- **R1 — two people.** The approver of a recovery can never be its initiator. The approve button is refused for the initiator, `reclaim sign` refuses to sign it, and every peer and the ledger reject it.
- **R2 — no single person holds both Operator and Approver.** The EA refuses such a directory.
- **Administrators cannot initiate, approve or bypass quorum.** There is no override.

## 2. Your signing key

```
reclaim sign init --id <you>            # creates ~/.reclaim/operator.key  (Windows: %USERPROFILE%\.reclaim\operator.key)
reclaim sign pubkey                     # shows your public key and fingerprint again
reclaim sign rotate                     # new key; send the new public key to the EA holder (old one stops working when the EA re-enrols you)
reclaim sign version                    # build information (informational only — verify the binary itself, see §6)
```

- The key is encrypted with your passphrase (PBKDF2-SHA256, 600 000 iterations → AES-256-GCM). Choose a long passphrase. Nobody, including the EA holder, needs it.
- Keep `--home` (the key directory) on **your** machine. A compromised device is a compromised key (T3, RR9): if you suspect it, tell the EA holder to remove you (`reclaim ea remove-operator`) and enrol a new key.
- `reclaim sign` has no network code. It never opens a connection or a URL. You move blocks in and out by copy and paste.

## 3. Signing a request, step by step

1. In the console, press the action (declare, approve, reject, revoke, declare issuer compromise). The console shows a block starting with `RECLAIM-SIGN-REQUEST-v2:` and a 6-character **short code**.
2. On your machine:
   ```
   reclaim sign sign --public <your copy of the EA public documents>
   ```
   and paste the block (or `--file request.txt`). Always pass `--public`: without it the tool cannot check the scope against the EA-signed trust config and capsules, and it warns you.
3. The tool decodes the request **itself** and shows:
   action and signing domain · incident and epoch IDs · type and summary · the capsule fingerprint (hash and four words) · workloads, resources, permissions · credential TTL and epoch lifetime · created and expiry times in **your local time and UTC** · your operator ID and key fingerprint · the payload hash · the short code.
4. **Check before you type anything:**
   - Is this the action you just pressed, for the incident you expect?
   - Do the permissions and workloads match what you were told is needed — nothing more?
   - Are the times sensible (created now; a recovery approval expires within 10 minutes)?
   - For an approval: **confirm the short code with the initiator over a separate channel** (phone or chat). Same code on both screens means both of you are looking at the same bytes.
   - If anything is unexpected, press **Ctrl+C**. Nothing is signed.
5. Type the confirmation word it asks for (the incident ID, or the key ID for an issuer compromise), then your passphrase.
6. Paste the `RECLAIM-SIGNATURE-v2:` block back into the console. The server's verdict appears.

The tool refuses on its own: unknown domains, missing fields, expired requests, approval/revocation requests living longer than 10 minutes, scope outside the capsule or above the trust-config TTL, approving your own declaration, signing on someone else's behalf, piped or non-interactive input, and a wrong confirmation word.

A signature is bound to one action in one domain. It cannot be replayed for another action, another incident or another domain.

## 4. What the statuses mean

**Incidents:** `DECLARED` → `APPROVED` (or `REJECTED`) → `VOTING` → `AUTHORIZED` → `ACTIVE` → `REVOKED` / `EXPIRED`. `RECORDED`: an incident declared without a recovery request. `DEGRADED`: fewer than 3 peers are eligible, so the ledger cannot obtain 3 status statements and refuses the epoch's credentials (fail closed); it returns to `ACTIVE` when enough peers are back. An epoch left with fewer than 3 countable signers after a quarantine or membership change stays unusable. `FAILED`: no quorum before the deadline. `ISSUER_LOST`: the coordinator restarted while the epoch was ACTIVE; the issuer key exists only in memory, so no new credentials can be issued — declare a new recovery (RR15). Terminal states are final.

**Revocations:** `PENDING` means *no guarantee yet* (RR3). `EFFECTIVE AT LEDGER` comes with a receipt: every recovery transaction numbered up to `fence_txn_seq` was committed before the revocation and stands; none after it can commit. `EFFECTIVE (3-peer commit)` and `EFFECTIVE, BYZANTINE-TOLERANT` add the peer path. Revocation is not retroactive, and cannot take effect across a partition that isolates you from both the ledger and the peer majority (RR4); the epoch's own expiry (≤ 10 min) is then the bound.

**Issuer trust:** a stolen IAM key works until a Security Analyst declares it compromised (RR1). After the ledger's receipt, every token with that key ID is rejected, whatever its issue time. A compromised key ID is never trusted again; a new IAM key needs an EA trust-config update (`reclaim ea trust-iam-key`).

**Audit:** VALID only when the chain reaches a checkpoint countersigned by 3 peers. Events after the last anchor are reported as an UNVERIFIED tail (RR8). INVALID means the chain was truncated, rewritten or signed with a wrong key — treat it as an incident.

**SAFE MODE:** fewer than 3 peers are eligible. Nothing can be authorized until enough peers are back. This is intended.

## 5. Login and lockout

- Sessions end after 15 minutes idle or 8 hours in total; the console then returns to the sign-in page and drops all data it held in memory.
- **10 wrong passwords lock the account and the client address for 15 minutes.** Someone can abuse this to lock you out (RR17). Your signing key is unaffected; another operator with the same role can act, or wait 15 minutes. Repeated lockouts are themselves an incident worth declaring.
- Your login password and your signing passphrase are different secrets. Never reuse one for the other.

## 6. Verifying the tools you run

Only use a `reclaim` binary you built yourself from a reviewed commit, or a release whose `SHA256SUMS` signature you verified (`scripts/release-verify.sh` / `release-verify.ps1`, see [RELEASE.md](RELEASE.md)), and whose release-key fingerprint matches the one read out to you by the EA holder at enrolment — not just the one printed in the repository (RR11).

## 7. When something looks wrong

| You see | Do |
|---|---|
| A signing request you did not initiate, or fields you did not expect | Ctrl+C. Tell the other operators. Do not sign. |
| The short code differs between you and the initiator | Do not sign. The two of you are not looking at the same request. |
| A gateway that shows data that contradicts the peers or the ledger | The gateway may be compromised (RR12). Signed (tier-2) actions still need your offline signature; verify the audit export with `reclaim audit verify` outside the coordinator. |
| LAB MODE banner on a production deployment | Stop. Lab mode must not run where it matters (RR13). |
| Analyst text | Advisory only. It never decides anything (RR14). |
