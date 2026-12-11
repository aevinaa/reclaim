import { useState } from 'react'
import { api } from '../api/gateway'
import { useLive, useResource } from '../api/Live'
import { useOperation } from '../api/useOperation'
import { useSession } from '../api/Session'
import type { IncidentView, PaymentResult } from '../api/types'
import { AsOf, ResourceState } from '../components/Live'
import { SigningFlow } from '../components/SigningFlow'
import { Badge, Button, Empty, Outcome, PageHeader, Panel, statusTone } from '../components/ui'
import { fmtDateTime, fmtRemaining, fmtTime, short } from '../lib/format'

const PEERS = ['peer-1', 'peer-2', 'peer-3', 'peer-4', 'peer-5']

function Epoch({ inc }: { inc: IncidentView }) {
  const { can } = useSession()
  const { now } = useLive()
  const a = inc.authorization!
  const live = ['VOTING', 'AUTHORIZED', 'ACTIVE', 'DEGRADED', 'ISSUER_LOST', 'APPROVED'].includes(inc.status)
  return (
    <Panel>
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-mono text-[14px] text-ink">{inc.epoch_id}</span>
        <Badge tone={statusTone(inc.status)}>{inc.status}</Badge>
        <span className="text-[13px] text-faint">
          incident {inc.id} · expires {fmtDateTime(a.expires_at)}
          {fmtRemaining(a.expires_at, now) ? ` (${fmtRemaining(a.expires_at, now)} left)` : ''}
        </span>
      </div>
      <dl className="mt-3 grid grid-cols-[170px_1fr] gap-y-1 text-[13px]">
        <dt className="text-faint">authorization hash</dt>
        <dd className="font-mono">{short(inc.authorization_hash, 14, 8)}</dd>
        <dt className="text-faint">scope</dt>
        <dd>
          {a.permissions.join(', ')} on {a.resources.join(', ')} for {a.workloads.join(', ')} · credential TTL ≤ {a.max_credential_ttl_seconds} s
        </dd>
        <dt className="text-faint">credentials issued</dt>
        <dd>{inc.credentials_issued}</dd>
      </dl>
      <div className="mt-4">
        <p className="mb-2 text-[13px] text-faint">Peer votes (3 distinct eligible signatures authorize)</p>
        <div className="grid grid-cols-5 gap-2">
          {PEERS.map((p) => {
            const v = inc.votes[p]
            const err = inc.vote_errors[p]
            return (
              <div key={p} className={`rounded-lg px-2 py-2 text-center text-[12.5px] ring-1 ring-inset ${v ? 'bg-ok/[0.08] text-ok ring-ok/25' : err ? 'bg-crimson/[0.06] text-[#ffb3b8] ring-crimson/20' : 'text-faint ring-line'}`} title={err ?? (v ? `signed ${v.vote.signed_at}` : 'no vote')}>
                {p}
                <span className="block">{v ? 'signed' : err ? 'refused' : '—'}</span>
              </div>
            )
          })}
        </div>
      </div>
      <ol className="mt-4 space-y-1 border-l border-line pl-4 text-[13px]">
        {inc.history.map((h, i) => (
          <li key={i}>
            <span className="text-faint">{fmtTime(h.at)}</span> <span className="text-ink">{h.from} → {h.to}</span> <span className="text-muted">· {h.reason}</span>
          </li>
        ))}
      </ol>
      {inc.revocations.length > 0 && (
        <div className="mt-4 space-y-2">
          {inc.revocations.map((rv) => (
            <div key={rv.hash} className="rounded-lg bg-white/[0.02] p-3 text-[13px] ring-1 ring-inset ring-line">
              <div className="flex flex-wrap gap-2">
                {rv.status.map((s) => (
                  <Badge key={s} tone={s === 'PENDING' ? 'warn' : 'crimson'}>
                    {s}
                  </Badge>
                ))}
              </div>
              <p className="mt-1 text-muted">{rv.explanation}</p>
              <p className="mt-1 text-faint">
                acked by {rv.acked_by?.length ? rv.acked_by.join(', ') : 'no peer yet'}
                {rv.receipt && ` · ledger receipt trust_seq ${rv.receipt.trust_seq}; transactions up to #${rv.receipt.fence_txn_seq} committed before it`}
              </p>
              <p className="mt-1 text-[12px] text-faint">
                Revocation propagates eventually: while PENDING there is no guarantee yet. It is not retroactive — transactions committed before the
                effective point stand and are identified by the receipt. It cannot take effect across a partition that cuts the revoker off from the
                ledger and the peer majority; the epoch lifetime (≤ 10 min) is the bound.
              </p>
            </div>
          ))}
        </div>
      )}
      {live && inc.status !== 'REVOKED' && (
        <div className="mt-4">
          <SigningFlow action="revoke" params={{ epoch_id: inc.epoch_id, reason: 'revoked by operator' }} submitPath={`/api/v2/epochs/${inc.epoch_id}/revoke`} label="Prepare epoch revocation" danger
            disabled={!can('recovery:revoke')} disabledReason="requires recovery:revoke" />
        </div>
      )}
    </Panel>
  )
}

function PaymentTest() {
  const { can } = useSession()
  const [amount, setAmount] = useState('42.00')
  const [res, setRes] = useState<PaymentResult | null>(null)
  const op = useOperation()
  const cents = Math.round(Number(amount) * 100)
  return (
    <Panel title="Payment test" description="payment-api performs ONE real ledger transaction with the credential it legitimately holds; the ledger's answer is shown unchanged.">
      <div className="flex flex-wrap items-end gap-3">
        <label className="text-[13.5px] text-muted">
          Amount
          <input value={amount} onChange={(e) => setAmount(e.target.value)} inputMode="decimal" className="mt-1 w-32 rounded-lg border border-line bg-black/30 px-3 py-2 text-ink" />
        </label>
        <Button variant="primary" disabled={!can('payment:test') || !(cents > 0)} busy={op.pending === 'pay'}
          onClick={() => void op.run('pay', 'Payment test', () => api.paymentTest(cents), (r) => { setRes(r); return r.committed ? `committed with the ${r.credential} credential` : 'not committed — see the ledger responses below' })}>
          Run payment test
        </Button>
        {!can('payment:test') && <span className="text-[13px] text-faint">requires payment:test</span>}
      </div>
      <div className="mt-3">
        <Outcome outcome={op.outcome} onDismiss={op.clear} />
      </div>
      {res && (
        <ul className="mt-3 space-y-1 text-[13px]">
          {res.attempts.map((a, i) => (
            <li key={i} className="font-mono">
              {a.credential} → {a.ledger_status === 201 ? `201 committed txn #${a.ledger_result?.txn_seq}` : `${a.ledger_status || 'no response'} ${a.error ?? ''}`}
            </li>
          ))}
        </ul>
      )}
    </Panel>
  )
}

export function Recovery() {
  const r = useResource(api.incidents)
  return (
    <div className="space-y-8">
      <PageHeader eyebrow="Recovery" title="Recovery epochs" description="Two operators approve, three peers verify and sign, the ledger verifies everything again on every request." aside={r.data && <AsOf serverTime={r.data.server_time} fetchedAt={r.fetchedAt} />} />
      <PaymentTest />
      <ResourceState r={r} what="epochs">
        {(v) => {
          const epochs = v.incidents.filter((i) => i.authorization)
          return epochs.length === 0 ? <Empty>No recovery epoch yet. An approved recovery declaration creates one.</Empty> : <div className="space-y-4">{epochs.map((i) => <Epoch key={i.id} inc={i} />)}</div>
        }}
      </ResourceState>
    </div>
  )
}
