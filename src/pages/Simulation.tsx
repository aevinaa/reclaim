import { useEffect, useRef, useState } from 'react'
import { Button, GlassSelect } from '../components/Button'
import { useGlide } from '../lib/useGlide'
import type { ReactNode } from 'react'
import {
  FileWarning,
  FlaskConical,
  KeyRound,
  Loader2,
  Play,
  RefreshCw,
  Repeat,
  RotateCcw,
  ServerCrash,
  ShieldX,
  Unplug,
  UserX,
} from 'lucide-react'
import type { LucideIcon } from 'lucide-react'
import { BlueprintPanel, Masthead, PaperSheet, Section, TitleBlock } from '../components/Panel'
import { ExecLog } from '../components/ExecLog'
import { PeerTopology } from '../components/PeerTopology'
import { topologyFromSandbox } from '../lib/topology'
import { StatusBadge } from '../components/StatusBadge'
import { DataTable } from '../components/DataTable'
import type { Column } from '../components/DataTable'
import {
  eligiblePeers,
  initialSandbox,
  scenarios,
  targetsFor,
  THRESHOLD,
  validWitnesses,
} from '../data/simulations'
import type { SandboxState, SimOutcome, SimRun } from '../data/simulations'
import { fmtTime, titleCase } from '../lib/format'
import { capsuleTone, toneDot } from '../lib/status'
import type { LogEntry, PeerId, Tone } from '../types'

const STEP_MS = 380

const icons: Record<string, LucideIcon> = {
  'iam-compromise': KeyRound,
  'rogue-peer': UserX,
  'replay-attack': Repeat,
  'network-partition': Unplug,
  'peer-failure': ServerCrash,
  'peer-restoration': RotateCcw,
  'workload-tamper': FileWarning,
  'excess-privilege': ShieldX,
}

const outcomeTone: Record<SimOutcome, Tone> = {
  RECOVERED: 'ok',
  RESTORED: 'ok',
  BLOCKED: 'ok',
  CONTAINED: 'info',
  DETECTED: 'info',
  REJECTED: 'info',
  DEGRADED: 'warn',
  STALLED: 'warn',
}

interface SessionLogEntry extends LogEntry {
  scenario: string
}

interface CurrentRun {
  runId: number
  scenarioId: string
  target: PeerId | null
  result: SimRun
  revealed: number
  done: boolean
  log: LogEntry[]
}

interface HistoryRow {
  runId: number
  at: string
  scenario: string
  target: PeerId | null
  outcome: SimOutcome
  headline: string
}

function peerChipLabel(s: SandboxState, id: PeerId): string {
  const p = s.peers[id]
  if (p.identity === 'QUARANTINED') return 'Quarantined'
  if (p.connection !== 'ONLINE') return titleCase(p.connection)
  return 'Verified'
}

export function Simulation() {
  const [sandbox, setSandbox] = useState<SandboxState>(initialSandbox)
  const [selectedId, setSelectedId] = useState(scenarios[0].id)
  const indexList = useRef<HTMLUListElement>(null)
  const indexMark = useGlide(indexList, 'button[aria-current="true"]', selectedId)
  const [targets, setTargets] = useState<Record<string, PeerId>>({})
  const [current, setCurrent] = useState<CurrentRun | null>(null)
  const [log, setLog] = useState<SessionLogEntry[]>([])
  const [history, setHistory] = useState<HistoryRow[]>([])
  const timer = useRef<number | null>(null)
  const seq = useRef(0)

  const running = current !== null && !current.done
  const scenario = scenarios.find((s) => s.id === selectedId) ?? scenarios[0]
  const available = targetsFor(scenario.target, sandbox)
  const chosen = targets[scenario.id]
  const target: PeerId | null = scenario.target ? (chosen && available.includes(chosen) ? chosen : (available[0] ?? null)) : null
  const blocked = scenario.target !== null && target === null

  useEffect(
    () => () => {
      if (timer.current !== null) window.clearInterval(timer.current)
    },
    [],
  )

  const run = () => {
    if (running || blocked) return
    const result = scenario.run(sandbox, target)
    const runId = ++seq.current
    const name = scenario.name
    setCurrent({ runId, scenarioId: scenario.id, target, result, revealed: 0, done: false, log: [] })

    let i = 0
    timer.current = window.setInterval(() => {
      const step = result.steps[i]
      const entry: LogEntry = { id: `r${runId}-s${i}`, at: new Date().toISOString(), ...step }
      setLog((prev) => [{ ...entry, scenario: name }, ...prev])
      i += 1
      const finished = i >= result.steps.length
      setCurrent((c) => (c && c.runId === runId ? { ...c, revealed: i, done: finished, log: [entry, ...c.log] } : c))
      if (finished) {
        if (timer.current !== null) window.clearInterval(timer.current)
        timer.current = null
        setSandbox(result.next)
        setHistory((h) => [
          { runId, at: new Date().toISOString(), scenario: name, target, outcome: result.outcome, headline: result.headline },
          ...h,
        ])
      }
    }, STEP_MS)
  }

  const reset = () => {
    if (timer.current !== null) window.clearInterval(timer.current)
    timer.current = null
    setSandbox(initialSandbox())
    setCurrent(null)
    setLog([])
    setHistory([])
    setTargets({})
  }

  const lastOutcome = (id: string) => {
    const name = scenarios.find((s) => s.id === id)?.name
    return history.find((h) => h.scenario === name)?.outcome
  }

  const viewing = current && current.scenarioId === scenario.id ? current : null
  const eligible = eligiblePeers(sandbox).length

  const historyCols: Column<HistoryRow>[] = [
    { key: 'n', header: 'Run', render: (h) => <span className="font-mono text-[13px] text-muted">#{h.runId}</span> },
    { key: 'at', header: 'Time (UTC)', hideBelow: 'sm', render: (h) => <span className="font-mono text-[13px] tabular text-muted">{fmtTime(h.at)}</span> },
    { key: 'scenario', header: 'Scenario', render: (h) => <span className="text-ink">{h.scenario}</span> },
    { key: 'target', header: 'Target', hideBelow: 'md', render: (h) => <span className="font-mono text-[13px] text-muted">{h.target ?? '—'}</span> },
    { key: 'outcome', header: 'Outcome', render: (h) => <span className={outcomeTone[h.outcome] === 'warn' ? 'text-warn' : outcomeTone[h.outcome] === 'ok' ? 'text-accent' : 'text-ink'}>{titleCase(h.outcome)}</span> },
    { key: 'headline', header: 'Result', hideBelow: 'lg', wrap: true, className: 'min-w-[16rem]', render: (h) => <span className="text-[13.5px] text-muted">{h.headline}</span> },
  ]

  const topo = topologyFromSandbox(sandbox)
  const outcome = viewing?.done ? viewing.result.outcome : null

  return (
    <div className="space-y-16">
      <Masthead
        kicker="Demo simulations — local sandbox, no backend"
        tone="warn"
        size="lg"
        title={
          <>
            Simulation
            <br />
            workbench.
          </>
        }
        lede={
          <p>
            Scenarios run in your browser against a small model of RECLAIM&apos;s rules. No attack is executed, no backend is contacted, and the
            snapshot on the other sheets does not change.
          </p>
        }
        aside={
          <div className="space-y-4 xl:w-[300px]">
            <TitleBlock
              heading="Bench"
              rows={[
                ['Mode', <span key="m" className="text-warn">Demo · in-browser</span>],
                ['Backend', 'None'],
                ['Runs', `${history.length}`],
                ['Eligible', `${eligible}/5 · need ${THRESHOLD}`],
              ]}
            />
            <Button onClick={reset} className="w-full">
              <RefreshCw className="h-3.5 w-3.5" aria-hidden /> Reset sandbox
            </Button>
          </div>
        }
      />

      <div className="grid gap-x-12 gap-y-12 lg:grid-cols-[14.5rem_minmax(0,1fr)]">
        <nav aria-label="Scenarios" className="min-w-0">
          <p className="eyebrow border-b border-line pb-3 text-faint">Scenario index</p>
          <ul ref={indexList} className="relative mt-2 grid sm:grid-cols-2 lg:grid-cols-1">
            {indexMark && (
              <li
                aria-hidden
                className="pointer-events-none absolute left-0 hidden w-full rounded-xl bg-white/[0.075] shadow-[inset_0_1px_0_rgb(255_255_255/0.06)] transition-[top,height] duration-[var(--dur-state)] ease-[var(--ease-out)] lg:block"
                style={{ top: indexMark.top, height: indexMark.height }}
              />
            )}
            {scenarios.map((s, n) => {
              const Icon = icons[s.id] ?? FlaskConical
              const active = s.id === scenario.id
              const last = lastOutcome(s.id)
              return (
                <li key={s.id}>
                  <button
                    type="button"
                    onClick={() => setSelectedId(s.id)}
                    aria-current={active ? 'true' : undefined}
                    className={`group relative flex w-full items-center gap-3 rounded-xl py-2.5 pl-3 pr-2 text-left text-[14.5px] font-medium transition-[color,background-color,transform] duration-[var(--dur-control)] active:scale-[0.985] ${
                      active ? 'text-ink max-lg:bg-white/[0.075]' : 'text-muted hover:bg-white/[0.03] hover:text-ink'
                    }`}
                  >
                    <span className={`font-mono text-[11px] transition-colors duration-[var(--dur-control)] ${active ? 'text-accent' : 'text-faint'}`} aria-hidden>
                      S-{String(n + 1).padStart(2, '0')}
                    </span>
                    <span className="min-w-0 flex-1 truncate">{s.name}</span>
                    <Icon className={`h-3.5 w-3.5 shrink-0 ${active ? 'text-muted' : 'text-faint'}`} strokeWidth={1.75} aria-hidden />
                    {last && <span className={`h-1.5 w-1.5 shrink-0 rounded-full ${toneDot[outcomeTone[last]]}`} title={`Last run: ${titleCase(last)}`} />}
                  </button>
                </li>
              )
            })}
          </ul>
        </nav>

        <div className="min-w-0 space-y-12">
          <div key={scenario.id} className="fade-in">
            <p className="kicker flex items-center gap-3 border-b border-line pb-3 text-faint">
              S-{String(scenarios.indexOf(scenario) + 1).padStart(2, '0')} · Scenario sheet <StatusBadge tone="warn">Demo</StatusBadge>
            </p>
            <h2 className="display mt-6 text-[40px] text-ink sm:text-[46px]">{scenario.name}</h2>
            <div className="mt-6 grid gap-x-12 gap-y-6 lg:grid-cols-2">
              <div>
                <h3 className="eyebrow text-faint">Description</h3>
                <p className="mt-2 text-[15.5px] leading-relaxed text-ink">{scenario.description}</p>
              </div>
              <div>
                <h3 className="eyebrow text-faint">Expected system response</h3>
                <p className="mt-2 text-[15.5px] leading-relaxed text-ink">{scenario.expected}</p>
              </div>
            </div>
            <p className="mt-6 text-[14px] text-muted">
              <span className="eyebrow mr-2 text-faint">Affected components</span>
              {scenario.components.join(' · ')}
            </p>

            <div className="mt-8 flex flex-wrap items-center gap-x-4 gap-y-3 border-y border-line py-4">
              {scenario.target && (
                <label className="flex items-center gap-3">
                  <span className="eyebrow text-faint" aria-hidden>
                    Target
                  </span>
                  <GlassSelect
                    size="md"
                    aria-label="Target peer"
                    value={target ?? ''}
                    disabled={available.length === 0 || running}
                    onChange={(e) => setTargets((t) => ({ ...t, [scenario.id]: e.target.value as PeerId }))}
                    className="font-mono"
                  >
                    {available.length === 0 && <option value="">no target available</option>}
                    {available.map((id) => (
                      <option key={id} value={id}>
                        {id} ({peerChipLabel(sandbox, id).toLowerCase()})
                      </option>
                    ))}
                  </GlassSelect>
                </label>
              )}
              <Button variant="primary" onClick={run} disabled={running || blocked} className="px-6">
                {running ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden /> : <Play className="h-3.5 w-3.5 fill-current" aria-hidden />}
                {running ? 'Running…' : 'Run simulation'}
              </Button>
              {blocked && (
                <span className="text-[14px] text-muted">
                  {scenario.id === 'peer-restoration'
                    ? 'No peer is offline, partitioned or quarantined. Run a failure scenario first.'
                    : 'No peer is available as a target in the current sandbox.'}
                </span>
              )}
              {running && current && current.scenarioId !== scenario.id && <span className="text-[14px] text-muted">Another scenario is running…</span>}
            </div>
          </div>

          <BlueprintPanel label="Fig. 6" caption="Test bench — the sandbox mesh is the workpiece; the tag records the last run" meta="Updates after each run" cols={10} rows={5} bodyClassName="p-4 sm:p-7">
            <div className="grid items-start gap-8 xl:grid-cols-[minmax(0,1fr)_minmax(0,340px)]">
              <section aria-label="Sandbox state" className="min-w-0">
                <PeerTopology
                  nodes={topo.nodes}
                  links={topo.links}
                  threshold={THRESHOLD}
                  label={`Sandbox mesh: ${eligible} of 5 peers eligible`}
                  className="mx-auto max-w-[380px]"
                  compact
                  ground="#0f1f2b"
                />
                <dl className="mt-4 border-t border-[#24485c] text-[14.5px] [&>div]:border-[#24485c]">
                  <SandboxRow label="IAM">
                    <span className={sandbox.iam === 'HEALTHY' ? 'text-ink' : 'text-crit'}>{titleCase(sandbox.iam)}</span>
                  </SandboxRow>
                  <SandboxRow label="Recovery Epoch">
                    {sandbox.epoch ? (
                      <span>
                        <span className="whitespace-nowrap font-mono text-[13px] text-ink">{sandbox.epoch.id}</span>{' '}
                        <span className={`kicker ${sandbox.epoch.state === 'ACTIVE' ? 'text-accent' : sandbox.epoch.state === 'REVOKED' ? 'text-crit' : 'text-warn'}`}>
                          {sandbox.epoch.state}
                        </span>
                      </span>
                    ) : (
                      <span className="text-muted">None</span>
                    )}
                  </SandboxRow>
                  <SandboxRow label="Trust Capsule">
                    <span className={capsuleTone[sandbox.capsule] === 'ok' ? 'text-ink' : 'text-crit'}>
                      {titleCase(sandbox.capsule)} · {validWitnesses(sandbox)}/5
                    </span>
                  </SandboxRow>
                  <SandboxRow label="Eligible">
                    <span className={eligible >= THRESHOLD ? 'text-ink' : 'text-warn'}>
                      {eligible}/5 <span className="text-muted">(need {THRESHOLD})</span>
                    </span>
                  </SandboxRow>
                </dl>
              </section>

              <PaperSheet
                className="xl:mt-6"
                header={[
                  ['Test tag', `S-${String(scenarios.indexOf(scenarios.find((x) => x.id === (viewing?.scenarioId ?? scenario.id)) ?? scenario) + 1).padStart(2, '0')}`],
                  ['Run', viewing ? `#${viewing.runId}` : '—'],
                ]}
                bodyClassName="px-5 pb-5 pt-3"
              >
                <p className="kicker text-muted">Result</p>
            <div className="mt-3 min-h-[3rem]">
                  {!viewing && <p className="text-[15px] text-muted">Not run yet in this session.</p>}
                  {viewing && !viewing.done && (
                    <p className="flex items-center gap-3 text-[15px] text-muted" role="status">
                      <Loader2 className="h-4 w-4 animate-spin text-accent" aria-hidden />
                      Executing step {viewing.revealed} of {viewing.result.steps.length}…
                    </p>
                  )}
                  {viewing?.done && outcome && (
                    <div className="fade-in" role="status">
                      <div>
                        <p className={`display text-[40px] ${outcomeTone[outcome] === 'warn' ? 'text-warn' : outcomeTone[outcome] === 'ok' ? 'text-accent' : 'text-ink'}`}>
                          {titleCase(outcome)}
                        </p>
                        {viewing.target && <p className="kicker mt-2 text-faint">Target {viewing.target}</p>}
                      </div>
                      <div className="mt-4 min-w-0">
                        <p className="text-[16px] text-ink">{viewing.result.headline}</p>
                        <dl className="mt-4 border-t border-line">
                          {viewing.result.facts.map((f) => (
                            <div key={f.label} className="grid grid-cols-[minmax(0,10rem)_minmax(0,1fr)] gap-4 border-b border-line py-2 text-[14.5px]">
                              <dt className="kicker pt-[3px] text-faint">{f.label}</dt>
                              <dd className="text-ink">{f.value}</dd>
                            </div>
                          ))}
                        </dl>
                      </div>
                    </div>
                  )}
                </div>
                  </PaperSheet>
            </div>
          </BlueprintPanel>

          <div>
            <p className="kicker mb-3 flex justify-between text-faint">
              <span>Execution log</span>
              <span>simulated · this run</span>
            </p>
            <ExecLog entries={[...(viewing?.log ?? [])].reverse()} empty="$ awaiting run" maxHeight="26rem" />
          </div>
        </div>

      </div>

      <div className="grid gap-x-16 gap-y-16 2xl:grid-cols-2">
        <Section index="02" title="Run history" description="This browser session only">
          <DataTable caption="Simulation run history" columns={historyCols} rows={history} rowKey={(h) => String(h.runId)} empty="No simulations run yet." dense />
        </Section>
        <Section index="03" title="Session log" description="All simulated events in the order they were emitted">
          <ExecLog
            entries={[...log].reverse()}
            empty="$ no simulated events yet"
            maxHeight="28rem"
            tag={(e) => <span className="text-muted"> · {(e as SessionLogEntry).scenario}</span>}
          />
        </Section>
      </div>
    </div>
  )
}

function SandboxRow({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="grid grid-cols-[7.5rem_minmax(0,1fr)] gap-3 border-b border-line py-2.5">
      <dt className="kicker pt-[3px] text-faint">{label}</dt>
      <dd className="min-w-0">{children}</dd>
    </div>
  )
}
