
import { useState } from 'react'
import { api } from '../api/gateway'
import { useResource } from '../api/Live'
import { useSession } from '../api/Session'
import type { IncidentView } from '../api/types'
import { AsOf, ResourceState, Simulated } from '../components/Live'
import { SigningFlow } from '../components/SigningFlow'
import { Badge, Empty, PageHeader, Panel, statusTone } from '../components/ui'
import { fmtDateTime, short } from '../lib/format'

const TYPES = [
  ['SIGNING_KEY_COMPROMISE', 'Signing-key compromise (requests recovery)'],
  ['SUSPICIOUS_ACTIVITY', 'Suspicious administrative activity'],
  ['IAM_UNAVAILABLE', 'IAM unavailable'],
] as const

function Declare() {
  const { can } = useSession()
  const [summary, setSummary] = useState('')
  const [type, setType] = useState<string>(TYPES[0][0])
  const [evidence, setEvidence] = useState('')
  const recovery = type === 'SIGNING_KEY_COMPROMISE'
  const allowed = can('incident:declare') && (!recovery || can('recovery:initiate'))
  return (
    <Panel title="Declare an incident" description="Your signature (reclaim sign) records the declaration. A recovery request then needs a DIFFERENT operator's approval and 3 peers.">
      <div className="grid gap-3 sm:grid-cols-2">
        <label className="text-[13.5px] text-muted">
          Type
          <select value={type} onChange={(e) => setType(e.target.value)} className="mt-1 w-full rounded-lg border border-line bg-black/30 px-3 py-2 text-ink">
            {TYPES.map(([v, l]) => (
              <option key={v} value={v}>
                {l}
              </option>
            ))}
          </select>
        </label>
        <label className="text-[13.5px] text-muted">
          Evidence hashes (comma-separated, optional)
          <input value={evidence} onChange={(e) => setEvidence(e.target.value)} className="mt-1 w-full rounded-lg border border-line bg-black/30 px-3 py-2 font-mono text-ink" />
        </label>
        <label className="text-[13.5px] text-muted sm:col-span-2">
          Summary
          <input value={summary} onChange={(e) => setSummary(e.target.value)} maxLength={200} className="mt-1 w-full rounded-lg border border-line bg-black/30 px-3 py-2 text-ink" />
        </label>
      </div>
      <div className="mt-4">
        <SigningFlow
          action="declare"
          params={{ incident_type: type, summary, requests_recovery: recovery, evidence_hashes: evidence.split(',').map((x) => x.trim()).filter(Boolean) }}
          submitPath="/api/v2/incidents"
          label={recovery ? 'Prepare recovery declaration' : 'Prepare declaration'}
          disabled={!allowed || !summary.trim()}
          disabledReason={!allowed ? 'not permitted for your roles' : 'enter a summary first'}
        />
      </div>
    </Panel>
  )
}

function IncidentCard({ inc }: { inc: IncidentView }) {
  const { can, session } = useSession()
  const d = inc.declaration.payload
  const mine = session?.operator_id === d.initiator
  return (
    <Panel>
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-mono text-[14px] text-ink">{inc.id}</span>
        <Badge tone={statusTone(inc.status)}>{inc.status}</Badge>
        <Badge>{d.incident_type}</Badge>
        {inc.simulated && <Simulated />}
      </div>
      <p className="mt-2 text-[14px] text-ink">{d.summary}</p>
      <dl className="mt-2 grid grid-cols-[150px_1fr] gap-y-1 text-[13px]">
        <dt className="text-faint">declared by</dt>
        <dd>
          {d.initiator} · key {inc.declaration.operator_signature.key_fingerprint} · {fmtDateTime(d.created_at)}
        </dd>
        <dt className="text-faint">declaration hash</dt>
        <dd className="font-mono">{short(inc.declaration_hash, 12, 6)}</dd>
        {inc.approval && (
          <>
            <dt className="text-faint">approved by</dt>
            <dd>
              {inc.approval.payload.approver} · key {inc.approval.operator_signature.key_fingerprint}
            </dd>
          </>
        )}
        {inc.rejection && (
          <>
            <dt className="text-faint">rejected by</dt>
            <dd>
              {inc.rejection.payload.approver}: {inc.rejection.payload.reason}
            </dd>
          </>
        )}
        {d.requests_recovery && d.scope && (
          <>
            <dt className="text-faint">requested scope</dt>
            <dd>
              {d.scope.permissions.join(', ')} on {d.scope.resources.join(', ')} for {d.scope.workloads.join(', ')}
            </dd>
            <dt className="text-faint">approval deadline</dt>
            <dd>{fmtDateTime(d.expires_at)}</dd>
          </>
        )}
      </dl>
      {inc.status === 'DECLARED' && (
        <div className="mt-4 grid gap-4 sm:grid-cols-2">
          <SigningFlow action="approve" params={{ incident_id: inc.id }} submitPath={`/api/v2/incidents/${inc.id}/approve`} label="Prepare approval"
            disabled={!can('recovery:approve') || mine} disabledReason={mine ? 'you declared this incident; another operator must approve (R1)' : 'requires the Recovery Approver role'} />
          <SigningFlow action="reject" params={{ incident_id: inc.id, reason: 'rejected by approver' }} submitPath={`/api/v2/incidents/${inc.id}/reject`} label="Prepare rejection" danger
            disabled={!can('recovery:approve') || mine} disabledReason={mine ? 'you declared this incident' : 'requires the Recovery Approver role'} />
        </div>
      )}
    </Panel>
  )
}

function Issuers() {
  const { can } = useSession()
  const r = useResource(api.issuers)
  return (
    <Panel title="Normal-IAM issuer trust" description="A stolen IAM key keeps working until a Security Analyst declares it compromised here. The declaration makes the ledger reject every token with that kid, regardless of its issue time, from the ledger's receipt on (PENDING until then).">
      <ResourceState r={r} what="issuers">
        {(v) =>
          (v.issuers ?? []).length === 0 ? (
            <Empty>No normal-IAM keys in the trust config.</Empty>
          ) : (
            <div className="space-y-4">
              {(v.issuers ?? []).map((k) => (
                <div key={k.kid} className="space-y-2">
                  <div className="flex flex-wrap items-center gap-2 text-[14px]">
                    <span className="font-mono text-ink">{k.kid}</span>
                    {k.distrust ? k.distrust.status.map((s) => <Badge key={s} tone={s === 'PENDING' ? 'warn' : 'crimson'}>{s === 'PENDING' ? 'DISTRUST PENDING' : `DISTRUSTED — ${s}`}</Badge>) : <Badge tone="ok">TRUSTED</Badge>}
                  </div>

                  {k.distrust && (
                    <p className="text-[13px] text-muted">
                      {k.distrust.explanation}
                      {k.distrust.receipt && ` Ledger trust_seq ${k.distrust.receipt.trust_seq}; transactions up to #${k.distrust.receipt.fence_txn_seq} were committed before it.`}
                    </p>
                  )}

                  <SigningFlow
                    action="issuer-compromise"
                    params={{ kid: k.kid, reason: 'signing key compromise' }}
                    submitPath={`/api/v2/issuers/${k.kid}/compromise`}
                    label="Prepare ISSUER_COMPROMISE"
                    danger
                    disabled={!can('issuer:declare-compromise')}
                    disabledReason="requires the Security Analyst role"
                  />
                </div>
              ))}
            </div>
          )
        }
      </ResourceState>
    </Panel>
  )
}

export function Incidents() {
  const r = useResource(api.incidents)
  return (
    <div className="space-y-8">
      <PageHeader eyebrow="Incidents" title="Declarations, approvals and issuer trust" description="Every security decision on this page is signed by an operator in reclaim sign and verified by the coordinator, every peer and the ledger." aside={r.data && <AsOf serverTime={r.data.server_time} fetchedAt={r.fetchedAt} />} />
      <div className="grid gap-6 lg:grid-cols-2">
        <Declare />
        <Issuers />
      </div>
      <ResourceState r={r} what="incidents">
        {(v) => (v.incidents.length === 0 ? <Empty>No incidents declared yet.</Empty> : <div className="space-y-4">{v.incidents.map((i) => <IncidentCard key={i.id} inc={i} />)}</div>)}
      </ResourceState>
    </div>
  )
}
