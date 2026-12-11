import { useState } from 'react'
import { api } from '../api/gateway'
import { useLive } from '../api/Live'
import { useOperation } from '../api/useOperation'
import { useSession } from '../api/Session'
import type { LabResult } from '../api/types'
import { Simulated } from '../components/Live'
import { Badge, Button, Empty, Outcome, PageHeader, Panel } from '../components/ui'

const SCENARIOS: [string, string][] = [
  ['compromise-iam', 'Marks normal-IAM as compromised (input only). Trust changes only when an analyst signs ISSUER_COMPROMISE.'],
  ['tamper-workload', 'payment-api reports a tampered image digest; the real credential check then refuses it.'],
  ['excess-privilege', 'payment-api requests iam:admin in its next credential request; workload policy refuses it.'],
  ['rogue-peer', 'An unregistered key sends a peer message; the real gossip verifier rejects it.'],
  ['replay-old-vote', 'Replays a vote from a finished epoch against the live one; the binding check rejects it.'],
  ['peer-offline', 'peer-5 stops answering and drops gossip; quorum and SAFE MODE react for real.'],
  ['peer-online', 'peer-5 answers again.'],
  ['byzantine-equivocation', 'peer-2 double-signs a conflicting authorization; peers build an equivocation proof, quarantine it and revoke both epochs.'],
  ['reset', 'Clears lab inputs. Never changes membership, quarantine or revocations.'],
]

export function Lab() {
  const { state } = useLive()
  const { can } = useSession()
  const op = useOperation()
  const [results, setResults] = useState<LabResult[]>([])
  if (!state?.lab_mode)
    return (
      <div className="space-y-6">
        <PageHeader eyebrow="Lab" title="Lab mode is off" description="Simulations exist only when the deployment is started with lab mode (reclaim local up --lab, or RECLAIM_LAB_MODE=true). Real faults are run from the host with reclaim fault." />
        <Empty>The backend refuses every lab route while lab mode is off.</Empty>
      </div>
    )
  return (
    <div className="space-y-8">
      <PageHeader eyebrow="Lab" title={<span className="flex items-center gap-3">Labelled simulations <Simulated /></span>} description="Each scenario changes one input; every reaction is the real code path. Effects are recorded with simulated: true." />
      <Outcome outcome={op.outcome} onDismiss={op.clear} />
      <div className="grid gap-3 md:grid-cols-2">
        {SCENARIOS.map(([id, text]) => (
          <Panel key={id}>
            <div className="flex items-start justify-between gap-3">
              <div>
                <p className="font-mono text-[14px] text-ink">{id}</p>
                <p className="mt-1 text-[13.5px] text-muted">{text}</p>
              </div>
              <Button size="sm" variant={id === 'reset' ? 'secondary' : 'primary'} disabled={!can('simulation:run')} busy={op.pending === id}
                onClick={() => void op.run(id, `Lab: ${id}`, () => api.lab(id), (r) => { setResults((x) => [r, ...x].slice(0, 10)); return r.outcome })}>
                Run
              </Button>
            </div>
          </Panel>
        ))}
      </div>
      {results.length > 0 && (
        <Panel title="Results (this session)">
          <ul className="space-y-2 text-[13.5px]">
            {results.map((r, i) => (
              <li key={i}>
                <Badge tone="violet">SIMULATED</Badge> <span className="font-mono text-ink">{r.scenario}</span> — <span className="text-muted">{r.outcome}</span>
                {r.detail !== undefined && <pre className="mt-1 overflow-auto rounded bg-black/30 p-2 text-[12px] text-faint">{JSON.stringify(r.detail, null, 2)}</pre>}
              </li>
            ))}
          </ul>
        </Panel>
      )}
      {!can('simulation:run') && <p className="text-[13px] text-faint">Running scenarios requires simulation:run (System Administrator or Security Analyst).</p>}
    </div>
  )
}
