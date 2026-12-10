import { useRef, useState } from 'react'
import type { ReactNode } from 'react'
import { Bug, Fingerprint, Flame, Layers, Play, Repeat2, RotateCcw, ShieldAlert, ShieldOff, UserX, Wifi, WifiOff } from 'lucide-react'
import { useBackend, useCoordinatorState } from '../api/BackendProvider'
import { coordinator } from '../api/coordinator'
import { errorSummary } from '../api/client'
import type { AuditEvent, CoordinatorAction } from '../api/types'
import { Badge, Button, Dot, PageHeader, Panel } from '../components/ui'
import { eventSummary, eventTone } from '../lib/events'
import { fmtTime, humanize } from '../lib/format'

interface Scenario {
  id: string
  title: string
  icon: ReactNode
  /** What the backend does when this runs. */
  does: string
  /** Which control is expected to respond. */
  guard: string
  run: (peer: string) => Promise<string>
  /** True when the outcome appears asynchronously (monitor loop). */
  async?: boolean
  needsPeer?: boolean
}

const action = (a: CoordinatorAction) => async () => {
  const r = await coordinator.action(a)
  return `POST /api/actions/${a} → HTTP ${r.status}`
}

const SCENARIOS: Scenario[] = [
  {
    id: 'compromise-iam',
    title: 'IAM compromise',
    icon: <ShieldAlert className="h-5 w-5" />,
    does: 'Marks the primary IAM as compromised; it stops issuing tokens.',
    guard: 'Ledger suspends normal tokens once recovery is active; autopilot (if on) declares and collects votes.',
    run: action('compromise-iam'),
    async: true,
  },
  {
    id: 'equivocate',
    title: 'Compromised peer',
    icon: <Fingerprint className="h-5 w-5" />,
    does: 'Makes the chosen peer sign two contradictory statements for the same identity challenge.',
    guard: 'Challenge monitor detects equivocation, quarantines the peer and revokes any epoch it signed.',
    run: async (peer) => (await coordinator.equivocate(peer)).data.message,
    async: true,
    needsPeer: true,
  },
  {
    id: 'rogue-peer',
    title: 'Rogue peer',
    icon: <UserX className="h-5 w-5" />,
    does: 'Sends a signed PEER_HELLO from an unregistered key claiming to be a recovery signer.',
    guard: 'Membership check rejects the unknown identity.',
    run: action('rogue-peer'),
  },
  {
    id: 'replay-old-vote',
    title: 'Replay attack',
    icon: <Repeat2 className="h-5 w-5" />,
    does: 'Re-submits the last real vote a peer signed. Needs an epoch with at least one recorded vote.',
    guard: 'Replay guard rejects the reused nonce and message ID.',
    run: action('replay-old-vote'),
  },
  {
    id: 'kill-peer',
    title: 'Network partition',
    icon: <WifiOff className="h-5 w-5" />,
    does: 'Cuts peer-5 off: it stops signing and gossiping (the backend wires this fault to peer-5).',
    guard: 'peer-5 loses eligibility; with fewer than 3 verified peers the coordinator enters safe mode.',
    run: action('kill-peer'),
    async: true,
  },
  {
    id: 'excess-privilege',
    title: 'Excess privilege',
    icon: <Layers className="h-5 w-5" />,
    does: 'Requests iam:admin for payment-api against the capsule’s allowed actions.',
    guard: 'Credential permission policy denies the escalation.',
    run: action('excess-privilege'),
  },
  {
    id: 'tamper-workload',
    title: 'Workload tamper',
    icon: <Bug className="h-5 w-5" />,
    does: 'Makes payment-api present a tampered image digest on its next recovery credential request.',
    guard: 'Attestation against the trust capsule fails; no credential is issued. Run a payment on the Recovery page to trigger it.',
    run: action('tamper-workload'),
  },
  {
    id: 'burn-epoch',
    title: 'Burn epoch',
    icon: <Flame className="h-5 w-5" />,
    does: 'Destroys the current epoch’s issuer key and revokes the epoch.',
    guard: 'No further credentials can be issued; votes and activation are blocked.',
    run: action('burn-epoch'),
  },
]

interface RunRecord {
  id: number
  scenario: string
  ok: boolean
  message: string
  at: number
  evidence: AuditEvent[]
  collecting: boolean
}

export function Simulation() {
  const s = useCoordinatorState()
  const { audit, refresh, connection } = useBackend()
  const [peer, setPeer] = useState('peer-2')
  const [pending, setPending] = useState<string | null>(null)
  const [runs, setRuns] = useState<RunRecord[]>([])
  const runId = useRef(0)

  async function execute(sc: Scenario) {
    if (sc.id === 'burn-epoch' && !window.confirm('Burn the current epoch? The issuer key is destroyed.')) return
    const before = Math.max(0, ...(audit?.events ?? []).map((e) => e.sequence))
    const id = ++runId.current
    const at = Date.now()
    setPending(sc.id)
    let rec: RunRecord
    try {
      const message = await sc.run(peer)
      rec = { id, scenario: sc.needsPeer ? `${sc.title} · ${peer}` : sc.title, ok: true, message, at, evidence: [], collecting: true }
    } catch (err) {
      rec = { id, scenario: sc.needsPeer ? `${sc.title} · ${peer}` : sc.title, ok: false, message: errorSummary(err), at, evidence: [], collecting: true }
    }
    setPending(null)
    const update = (patch: Partial<RunRecord>) => setRuns((rs) => rs.map((r) => (r.id === id ? { ...r, ...patch } : r)))
    setRuns((rs) => [rec, ...rs].slice(0, 6))
    // Evidence: audit events the coordinator appended after this run started.
    // Some controls act on the next monitor cycle (every 2 s), so look twice more.
    for (const wait of sc.async ? [0, 2500, 2500] : [0]) {
      if (wait) await new Promise((r) => setTimeout(r, wait))
      try {
        const log = await coordinator.audit()
        update({ evidence: log.data.events.filter((e) => e.sequence > before) })
      } catch {
        /* reported by the connection banner */
      }
    }
    update({ collecting: false })
    void refresh()
  }

  const disabled = pending !== null || connection !== 'online'

  return (
    <div>
      <PageHeader
        eyebrow="Simulation"
        title="Attack & Recovery Scenarios"
        description="Each scenario calls a fault or attack endpoint on the running backend. Nothing is simulated in the browser: the result and the audit evidence below come from the coordinator."
      />

      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        {SCENARIOS.map((sc) => (
          <article key={sc.id} className="glass-panel fade-in flex flex-col p-5">
            <div className="flex items-start justify-between gap-3">
              <span className="flex h-10 w-10 items-center justify-center rounded-xl bg-crimson/[0.12] text-crimson-soft ring-1 ring-inset ring-crimson/25">{sc.icon}</span>
              <Button
                size="sm"
                variant={sc.id === 'burn-epoch' ? 'danger' : 'secondary'}
                aria-label={`Run ${sc.title}`}
                busy={pending === sc.id}
                disabled={disabled || (sc.id === 'burn-epoch' && !s.epoch)}
                onClick={() => void execute(sc)}
                icon={<Play className="h-3.5 w-3.5" />}
              >
                Run
              </Button>
            </div>
            <h2 className="mt-4 text-[16px] font-medium text-ink">{sc.title}</h2>
            <p className="mt-1.5 text-[13.5px] leading-relaxed text-muted">{sc.does}</p>
            <p className="mt-3 border-t border-line pt-3 text-[13px] leading-relaxed text-faint">
              <span className="text-muted">Expected control: </span>
              {sc.guard}
            </p>
            {sc.needsPeer && (
              <label className="mt-3 flex items-center gap-2 text-[13.5px] text-muted">
                Target
                <select
                  value={peer}
                  onChange={(e) => setPeer(e.target.value)}
                  className="h-9 flex-1 rounded-lg bg-white/[0.04] px-2.5 text-ink ring-1 ring-inset ring-line-strong [&>option]:bg-[#151316]"
                  aria-label="Target peer"
                >
                  {s.peers.map((p) => (
                    <option key={p.id} value={p.id}>
                      {p.id} · {humanize(p.status)}
                    </option>
                  ))}
                </select>
              </label>
            )}
          </article>
        ))}
      </div>

      <Panel
        className="mt-6"
        title="Environment"
        description="Restore the partitioned peer, or reset the demo environment. Reset is the only operation that clears quarantine."
        actions={
          <>
            <Button size="sm" icon={<Wifi className="h-3.5 w-3.5" />} disabled={disabled} busy={pending === 'restore-peer'} onClick={() => void execute({ id: 'restore-peer', title: 'Restore peer-5', icon: null, does: '', guard: '', run: action('restore-peer'), async: true })}>
              Restore peer-5
            </Button>
            <Button
              size="sm"
              icon={<RotateCcw className="h-3.5 w-3.5" />}
              disabled={disabled}
              busy={pending === 'reset'}
              onClick={() => {
                if (!window.confirm('Reset the demo environment? This restores IAM and the workload, discards the current epoch, brings every peer back online and clears quarantine. The audit chain is kept.')) return
                void execute({ id: 'reset', title: 'Reset environment', icon: null, does: '', guard: '', run: action('reset'), async: true })
              }}
            >
              Reset environment
            </Button>
          </>
        }
      >
        <div className="flex flex-wrap gap-x-8 gap-y-2 text-[14px]">
          <span className="text-muted">
            Primary IAM <Badge tone={s.primary_iam === 'HEALTHY' ? 'ok' : 'crimson'}>{humanize(s.primary_iam)}</Badge>
          </span>
          <span className="text-muted">
            Security level <Badge tone={s.security_level === 'SECURE' ? 'ok' : 'crimson'}>{humanize(s.security_level)}</Badge>
          </span>
          <span className="text-muted">
            Epoch {s.epoch ? <Badge tone="violet">{s.epoch.status}</Badge> : <Badge>None</Badge>}
          </span>
          <span className="text-muted">
            Quarantined {s.peers.filter((p) => p.status === 'QUARANTINED').map((p) => p.id).join(', ') || 'none'}
          </span>
        </div>
      </Panel>

      <Panel className="mt-6" title="Results" description="The backend’s response to each run, and the audit events it produced">
        {runs.length === 0 ? (
          <p className="text-[14px] text-muted">No scenario has been run in this session.</p>
        ) : (
          <ul className="space-y-4">
            {runs.map((r) => (
              <li key={r.id} className="rounded-xl bg-white/[0.02] p-4 ring-1 ring-inset ring-line">
                <div className="flex flex-wrap items-center gap-3">
                  <Badge tone={r.ok ? 'ok' : 'crimson'}>{r.ok ? 'Accepted' : 'Refused'}</Badge>
                  <span className="font-medium text-ink">{r.scenario}</span>
                  <span className="text-[13px] text-faint">{new Date(r.at).toLocaleTimeString()}</span>
                </div>
                <p className="mt-2 break-words text-[14px] text-muted">{r.message}</p>
                <div className="mt-3">
                  <p className="text-[13px] text-faint">
                    {r.evidence.length ? `${r.evidence.length} audit event${r.evidence.length === 1 ? '' : 's'}` : 'No audit events'}
                    {r.collecting ? ' so far — still collecting…' : ''}
                  </p>
                  {r.evidence.length > 0 && (
                    <ol className="mt-2 space-y-1.5">
                      {r.evidence.map((e) => (
                        <li key={e.sequence} className="flex items-start gap-2.5 text-[13.5px]">
                          <span className="mt-1.5">
                            <Dot tone={eventTone(e.event_type)} />
                          </span>
                          <span className="min-w-0">
                            <span className="text-ink">{e.event_type}</span>
                            <span className="text-faint">
                              {' '}
                              · {e.actor} · {fmtTime(e.timestamp)}
                            </span>
                            {eventSummary(e.event_type, e.payload) && <span className="block text-muted">{eventSummary(e.event_type, e.payload)}</span>}
                          </span>
                        </li>
                      ))}
                    </ol>
                  )}
                </div>
              </li>
            ))}
          </ul>
        )}
      </Panel>

      <p className="mt-6 flex items-center gap-2 text-[13px] text-faint">
        <ShieldOff className="h-4 w-4" />
        Peer equivocation needs PHOENIX_LAB=true on the peers (the default in the local launcher and Compose). Arbitrary peer partitions are not supported by the backend.
      </p>
    </div>
  )
}
