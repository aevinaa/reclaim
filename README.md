# RECLAIM — Trust & Recovery Console (prototype frontend)

> When trust breaks, reclaim it collectively.

RECLAIM is a proposed distributed trust and recovery system. When a central
authority such as an IAM system is compromised, five independent peers verify
each other with Ed25519 and must reach a **3-of-5 quorum** before a
**Recovery Epoch** can authorize short-lived, scoped access. A **Trust
Capsule** is the known-good reference being recovered to, and every
security-relevant action lands in a hash-linked **audit chain**.

This repository is the **frontend prototype only**:

- **All data is mock data.** It is static, illustrative and labelled as such
  in the UI. Nothing is fetched from, or sent to, a live system.
- **The Simulation page runs DEMO SIMULATIONS** against a small in-browser
  sandbox model. It does not execute attacks, contact a backend, or change the
  mock snapshot shown on the other pages.
- **It is not a production security product.**

## Requirements

- Node.js **20.19+** or **22.12+** (required by Vite 8)
- npm 10+

## Run locally

```bash
npm install          # install dependencies
npm run dev          # start the dev server → http://localhost:5173
```

Other scripts:

```bash
npm run typecheck    # TypeScript project check (tsc -b)
npm run build        # type-check, then production build into dist/
npm run preview      # serve the production build → http://localhost:4173
```

These are the same on Windows (PowerShell or Command Prompt), macOS and Linux.

## Pages

| Route | Page | What it shows |
|---|---|---|
| `/` | Overview | System health, IAM status, peer summary, current Recovery Epoch, quorum progress, active incidents, recent activity, event volume |
| `/peers` | Peer Network | Interactive SVG mesh topology. Select a node or table row to open a details panel with identity, eligibility, vote, latency and recent events. Deep link: `/peers?peer=peer-3` |
| `/incidents` | Incident Monitoring | Summary, search, severity and status filters, incident table, details panel with event history. Deep link: `/incidents?id=INC-1A7E44C0` |
| `/recovery` | Recovery | Current epoch, the 8-stage chronological timeline, quorum progress, per-peer votes, previous attempts |
| `/security` | Security | Trust Capsule and witnesses, quorum requirements, peer verification, current epoch, audit chain integrity, isolated peers, security events |
| `/simulation` | Simulation | 8 demo scenarios with target selection, results, per-run event log, run history and a resettable sandbox |

Simulation scenarios: IAM compromise, rogue peer, replay attack, network
partition, peer failure, peer restoration, workload tampering and excess
privilege. Their outcomes depend on the current sandbox state. For example,
after three peer failures an IAM compromise **stalls**: fewer than 3 peers are
eligible, so nothing is issued. Restoring a quarantined peer is **rejected**,
because quarantine is lifted only by an explicit, audited reset.

## Project structure

```
src/
  components/      Sidebar, Header, StatusBadge, Metric, Panel, PeerTopology,
                   DataTable, Timeline, EventLog, QuorumMeter
  layouts/         DashboardLayout (sidebar + header + routed page)
  pages/           Overview, PeerNetwork, Incidents, Recovery, Security, Simulation
  data/
    mockData.ts    ALL mock data (one consistent scenario across every page)
    simulations.ts Demo scenario definitions + local sandbox model
  lib/             formatting, status→tone mapping, mock hash generator
  types/index.ts   Shared domain types
  routes.ts        Navigation config
  App.tsx          Routes (pages are code-split)
  main.tsx         Entry point
  index.css        Tailwind v4 import + design tokens (@theme)
```

## Replacing mock data with a backend

Components read data only from `src/data/mockData.ts`, using the types in
`src/types/index.ts`. To connect a real API:

1. Fetch responses in the same shapes, or map them into these types.
2. Replace the exports in `mockData.ts` (e.g. with hooks such as `usePeers()`).
3. Remove the "mock data" notices: `MockNotice` in `components/Panel.tsx`, the
   sidebar footer, and the header's Prototype tag.

No API calls exist in this codebase today. The simulation sandbox in
`simulations.ts` is a UI demo, not a client for real attack tooling.

## Design notes — refined

*Less, but better.* Every effect has a job.

**Typography.** One family, Inter (bundled via `@fontsource-variable/inter`),
used everywhere. Hierarchy comes from weight, size, tracking and leading:

- page headings 46–80 px at weight 650 with tight tracking
- section titles 28 px
- body text 15 px, and ledes 19 px
- IDs and timestamps stay in Inter, with a slashed zero
- the `font-display` and `font-mono` utilities are roles, not separate fonts

**Colour and light**

- deep navy ground with a very faint drafting grid and soft ambient light
- teal marks healthy or verified; amber marks warnings; red marks critical
  states only

**Surfaces**

- **Diagram stages** (`BlueprintPanel`): rounded, softly lit, with a faint
  grid.
- **Inspection surfaces** (`PaperSheet`): one quiet elevated layer per page,
  with a label/value header row.
- No cream blocks, crop marks, rulers or outlined numerals. Emphasis comes
  from small tinted capsules: the eligibility record, the verdict and severity.

**Controls: one component file.** `src/components/Button.tsx` is the only
place glass reaches the UI:

- `Button` / `ButtonLink`, in two variants:
  - `primary`: teal-tinted glass, one per view (Run simulation, Review open
    incidents)
  - `secondary`: clear glass, for navigation and reversible actions
- Two sizes:
  - `sm`: 40 px, matching selects and search
  - `md`: 44 px
- `IconButton`: round glass, for close and menu.
- `SegmentedControl`: a glass thumb that slides to the selected option (the
  severity filter).
- `GlassSelect`: a native select with a glass finish and its own chevron.

How glass behaves:

- Layers: a translucent fill with backdrop blur, a restrained top reflection,
  and a hairline border lit from above.
- Hover: brightens and lifts 1 px.
- Press: settles in 90 ms (scales to 0.97, with an inset shadow); release eases
  back.
- Panels, tables, cards and the avatar are not glass.

**Motion.** One easing curve (`--ease-out`) and three durations:

- `--dur-control` 220 ms
- `--dur-state` 320 ms
- `--dur-move` 640 ms

Where it is used:

- Pages rise into place on route change.
- The sidebar and scenario-index highlights glide to the current item.
- The selected table row grows its accent bar.
- Detail panels fade in.
- Everything is disabled under `prefers-reduced-motion`.

**Depth: the peer network only.** No tilted plane; the drawing stays
square-on. `DepthStage` publishes the pointer position as `--px` and `--py`.
These are registered custom properties, so the movement eases rather than
jumps. Five layers shift by different amounts:

- ground −3 px
- shadows +1 px
- links +3 px
- hub +5 px
- peers +8 px

What the depth shows:

- Live peers sit on a lit, translucent seat, float above a contact shadow and
  carry a specular highlight.
- Unreachable peers rest flat. Height means "reachable".
- Live links are drawn as rods (a dim sheath around a bright core) that cast
  soft shadows.
- Hovering or selecting a peer raises it, widens its shadow and sends a signal
  along its working links.
- Parallax is off on touch screens and with reduced motion.

## Deploying the build

`npm run build` outputs static files to `dist/`. The app uses client-side
routing (`BrowserRouter`). When hosting it, configure the server to fall back
to `index.html` for unknown paths so deep links such as `/security` work on
refresh. `npm run preview` already does this.
