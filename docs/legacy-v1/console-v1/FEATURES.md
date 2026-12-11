# Implemented features

Every page renders only after the coordinator has answered `GET /api/state`.

## Overview

- **Hero with two actions:**
  - *Initiate recovery* (*Open recovery* when an epoch exists) goes to Recovery.
  - *View network* goes to Network.
- **Figures from the audit chain:**
  - incidents declared
  - share of epochs that reached quorum
  - mean time from declaration to `EPOCH_AUTHORIZED`
- **System status:** primary IAM, application, security level, recovery mesh, trust capsule, and verified peers against the threshold.
- **Current epoch:** ID, status, revocation, a signature progress bar, and expiry.
- **Recent activity:** the latest signed audit events.

## Network

- **Topology:** the five registered peers, the gossip links each peer reports as verified (from `GET /mesh/status`, relayed by the coordinator), and signature lines into the quorum core for the current epoch.
- **Network status:**
  - peers verified and reachable
  - quorum policy
  - identity challenges answered
  - verified gossip links and their transport
  - security level
- **Peer detail:**
  - eligibility (the coordinator's own rule: `VERIFIED` with a heartbeat under 8 s)
  - selected-signer and signed flags
  - heartbeat, roles, fingerprint, Ed25519 key
  - the latest challenge verdict, reason, latency and proof hash
  - libp2p ID, listen addresses and links
- **Fault controls:**
  - inject signed equivocation (any peer)
  - partition and restore (peer-5 only, as wired in the backend)
- **Peer register table**, which is keyboard-selectable.

## Incidents

- **Declare incident** calls `POST /api/recovery/declare`.
- **Recovery incidents:**
  - one row per declaration, with epoch, time, initiator, votes accepted and rejected, time to quorum, and status
  - status is live for the current epoch; for past ones it is the last recorded outcome (burned, revoked, closed by reset, superseded)
  - rows expand into the incident's event timeline
- **Security detections:** every attack, fault or rejected check in the chain, with a Critical/Warning filter.

## Recovery

- **Stepper:** Request → Peer approval → Issue credentials → Closed, driven by epoch status, signatures and credentials issued under the epoch. A failed step is shown as failed.
- **Recovery request:** incident, reason, initiator, time and primary IAM state.
- **Peer approvals:**
  - progress against the threshold
  - per-peer eligibility
  - a **Request** button that calls `POST /api/recovery/vote/{peer}`
  - refusals are shown verbatim
- **Recovery epoch:**
  - ID, status, start, expiry with a countdown, scope, credential TTL, ephemeral issuer key
  - credentials issued
  - **Burn epoch**
- **Signed authorization:** authorization hash, trust snapshot hash, and each peer's Ed25519 signature.
- **Automatic recovery:** on/off toggle, selected signers and signer changes.
- **Recovered workload:** **Run payment** calls payment-api. It shows the ledger's HTTP status, the credential source (normal IAM or recovery epoch), the subject, the issuer and the transaction, or the refusal reason.

## Simulation

Each scenario card calls one backend endpoint:
- IAM compromise
- Compromised peer (equivocation, with a target picker)
- Rogue peer
- Replay attack
- Network partition
- Excess privilege
- Workload tamper
- Burn epoch

The Environment panel has **Restore peer-5** and **Reset environment**, with confirmation.

Results show the backend's response and the **audit events the run produced**. These are read back from `GET /api/audit`. Asynchronous controls (the 2 s challenge monitor) are re-read twice over about 5 s.

## Security

- **Audit chain integrity:**
  - **Verify chain** (`POST /api/audit/verify`)
  - event count, audit public key and head hash
- **Security counters** from `GET /metrics`, as a chart.
- **Trust capsule:**
  - identity, hash, status, image and config digests
  - allowed actions and resources, maximum TTL
  - the trusted witnesses with their capsule-witness signatures
- **Identity challenges:** verdict, reason, latency, time and proof hash for every peer.
- **AI analyst:** status, model, assessments, or the reason it is off.
- **Access to the API:** what the backend does and does not enforce.

## Audit History

- An events-per-minute chart.
- **Search and filters:** full-text search and an event-type filter.
- **Rows expand** to incident and epoch IDs, previous and current hash, signature, and payload.
- **Verify chain**.
- **Download log:** the exact `GET /api/audit` response plus an export timestamp, as JSON.
- New events arrive over the live stream.

## Throughout

- **Live updates:** state polling, the SSE audit stream, and a refresh after every operation.
- **Navigation bell:** shows new audit events from the stream and the stream's connection state.
- **Clear states:** configuration error, loading, coordinator unavailable, a stale banner when the coordinator is lost, and a payment-api error when that service is down.
- **Responsive layout:** a collapsible navigation below 1024 px, tables that scroll inside their panels, and no page overflow at 390 px.
- **Accessibility and motion:** reduced-motion support, keyboard access to rows and peers, and visible focus rings.
- **Design:** one type family (Inter), charcoal with restrained crimson, glass panels, and pages that are code-split.
