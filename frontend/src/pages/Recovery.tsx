import { useEffect, useMemo, useState } from 'react'
import type { ReactNode } from 'react'
import { Check, Clock3, Flame, Lock, Play, Power, Send, X } from 'lucide-react'
import { useBackend, useCoordinatorState } from '../api/BackendProvider'
import { coordinator } from '../api/coordinator'
import { payment } from '../api/payment'
import { errorSummary } from '../api/client'
import { useOperation } from '../api/useOperation'
import type { CoordinatorState, EpochAuthorizationResponse, PaymentResult, Peer } from '../api/types'
import { LayerStack } from '../components/LayerStack'
import { Badge, Button, Code, Empty, KeyValue, Outcome, PageHeader, Panel, statusTone } from '../components/ui'
import { fmtDateTime, fmtRemaining, humanize, isUnsetTime, list, peerShort, short } from '../lib/format'

const ENDED = ['REVOKED', 'EXPIRED', 'FAILED']

/* ── Stepper ────────────────────────────────────────────────────────── */

type StepState = 'done' | 'current' | 'todo' | 'failed'

function steps(s: CoordinatorState, credentials: number): { label: string; state: StepState; note: string }[] {
  const e = s.epoch
  if (!e) return [
    { label: 'Request', state: 'current', note: 'No epoch open' },
    { label: 'Peer approval', state: 'todo', note: '' },
    { label: 'Issue credentials', state: 'todo', note: '' },
    { label: 'Closed', state: 'todo', note: '' },
  ]
  const burned = e.revocation_state === 'BURNED'
  const ended = ENDED.includes(e.status) || burned
  const authorized = ['AUTHORIZED', 'ACTIVE', 'DEGRADED'].includes(e.status) || (e.approved_peer_ids?.length ?? 0) >= e.threshold
  const failedApproval = ended && !authorized
  return [
    { label: 'Request', state: 'done', note: e.incident_id },
    {
      label: 'Peer approval',
      state: authorized ? 'done' : failedApproval ? 'failed' : 'current',
      note: `${e.approved_peer_ids?.length ?? 0} of ${e.threshold} signatures`,
    },
    {
      label: 'Issue credentials',
      state: credentials > 0 ? 'done' : authorized && !ended ? 'current' : ended && authorized ? 'failed' : 'todo',
      note: credentials > 0 ? `${credentials} issued` : authorized && !ended ? 'Epoch usable' : '',
    },
    {
      label: 'Closed',
      state: ended ? (e.status === 'REVOKED' && e.revocation_state === 'SIGNER_QUARANTINED' ? 'failed' : 'done') : 'todo',
      note: ended ? humanize(burned ? `${e.status} · BURNED` : e.status) : '',
    },
  ]
}

function Stepper({ items }: { items: ReturnType<typeof steps> }) {
  return (
    <ol className="grid grid-cols-4 gap-2">
      {items.map((st, i) => {
        const circle = {
          done: 'bg-crimson text-white',
          current: 'bg-crimson/20 text-[#ffd9db] ring-1 ring-crimson',
          todo: 'bg-transparent text-faint ring-1 ring-line-strong',
          failed: 'bg-transparent text-crimson-soft ring-1 ring-crimson/60',
        }[st.state]
        return (
          <li key={st.label} className="relative flex flex-col items-center text-center">
            {i > 0 && (
              <span aria-hidden className={`absolute right-1/2 top-[15px] h-px w-full ${items[i - 1].state === 'done' && st.state !== 'todo' ? 'bg-crimson' : 'bg-line-strong'}`} style={{ marginRight: 16 }} />
            )}
            <span className={`relative z-10 flex h-8 w-8 items-center justify-center rounded-full text-[13px] font-semibold transition-colors duration-500 ${circle}`}>
              {st.state === 'done' ? <Check className="h-4 w-4" /> : st.state === 'failed' ? <X className="h-4 w-4" /> : i + 1}
            </span>
            <span className={`mt-2 text-[13.5px] ${st.state === 'current' ? 'font-medium text-ink' : 'text-muted'}`}>{st.label}</span>
            {st.note && <span className="mt-0.5 hidden text-[12.5px] text-faint sm:block">{st.note}</span>}
          </li>
        )
      })}
    </ol>
  )
}

/* ── Approvals ──────────────────────────────────────────────────────── */

function eligible(p: Peer) {
  return p.status === 'VERIFIED' && !isUnsetTime(p.last_heartbeat) && Date.now() - new Date(p.last_heartbeat).getTime() < 8000
}

function Approvals({ s, op }: { s: CoordinatorState; op: ReturnType<typeof useOperation> }) {
  const e = s.epoch
  const votes = e?.approved_peer_ids?.length ?? 0
  const threshold = e?.threshold ?? s.quorum.threshold
  const voting = e?.status === 'VOTING' && e.revocation_state === 'NONE'
  const selected = s.automation.selected_signers ?? []
  return (
    <Panel
      title={`Peer approvals (${threshold}-of-${s.peers.length})`}
      description={voting ? 'Ask a peer to verify and sign the epoch authorization' : e ? `Epoch is ${humanize(e.status).toLowerCase()}; it is not accepting votes` : 'Declare an incident to open voting'}
      actions={<span className="text-[15px] text-ink">{votes} / {threshold}</span>}
    >
      <div className="h-1.5 overflow-hidden rounded-full bg-white/[0.06]">
        <div className="h-full rounded-full bg-crimson transition-[width] duration-700 ease-[var(--ease)]" style={{ width: `${Math.min(100, (votes / threshold) * 100)}%` }} />
      </div>
      <ul className="mt-5 grid gap-2 sm:grid-cols-2">
        {s.peers.map((p) => {
          const signed = Boolean(e?.authorization_signatures?.[p.id])
          const ok = eligible(p)
          return (
            <li key={p.id} className="flex items-center justify-between gap-3 rounded-xl bg-white/[0.025] px-3.5 py-2.5 ring-1 ring-inset ring-line">
              <span className="flex min-w-0 items-center gap-2.5">
                <span className={`flex h-7 min-w-9 items-center justify-center rounded-md px-1.5 text-[12.5px] font-semibold ${signed ? 'bg-crimson/20 text-[#ffd9db]' : 'bg-white/[0.05] text-muted'}`}>
                  {peerShort(p.id)}
                </span>
                <span className="min-w-0">
                  <span className="block text-[13.5px] text-ink">{signed ? 'Signed' : ok ? 'Eligible' : humanize(p.status)}</span>
                  <span className="block truncate text-[12.5px] text-faint">{selected.includes(p.id) ? 'Selected signer' : ok ? 'Fresh proof' : 'No fresh proof'}</span>
                </span>
              </span>
              {signed ? (
                <Check className="h-4 w-4 text-crimson-soft" aria-label={`${p.id} signed`} />
              ) : (
                <Button
                  size="sm"
                  variant="ghost"
                  icon={<Send className="h-3.5 w-3.5" />}
                  busy={op.pending === `vote-${p.id}`}
                  disabled={op.disabled || !e}
                  onClick={() => void op.run(`vote-${p.id}`, `Signature request to ${p.id}`, () => coordinator.vote(p.id), () => `${p.id} verified the authorization, signed it and the coordinator accepted the vote`)}
                  aria-label={`Request signature from ${p.id}`}
                >
                  Request
                </Button>
              )}
            </li>
          )
        })}
      </ul>
      <p className="mt-4 text-[13px] text-faint">
        Requests go to POST /api/recovery/vote/&lt;peer&gt;. Ineligible peers can be asked too: the coordinator refuses them, and that refusal is shown as is.
      </p>
    </Panel>
  )
}

/* ── Workload test ──────────────────────────────────────────────────── */

function WorkloadTest() {
  const { refresh } = useBackend()
  const [busy, setBusy] = useState(false)
  const [result, setResult] = useState<{ status: number; data: PaymentResult } | { error: string } | null>(null)
  if (!payment.configured()) {
    return (
      <Panel title="Recovered workload" description="payment-api → ledger-service">
        <p className="text-[14px] text-muted">Set VITE_PAYMENT_URL to run the workload through its current credential.</p>
      </Panel>
    )
  }
  return (
    <Panel
      title="Recovered workload"
      description="POST /api/pay on payment-api. It obtains a credential (normal IAM first, then the recovery epoch) and writes to the ledger."
      actions={
        <Button
          size="sm"
          icon={<Play className="h-3.5 w-3.5" />}
          busy={busy}
          onClick={async () => {
            setBusy(true)
            try {
              setResult(await payment.pay())
            } catch (err) {
              setResult({ error: errorSummary(err) })
            } finally {
              setBusy(false)
              void refresh()
            }
          }}
        >
          Run payment
        </Button>
      }
    >
      {!result ? (
        <p className="text-[14px] text-muted">Not run yet in this session.</p>
      ) : 'error' in result ? (
        <p className="rounded-lg bg-crimson/[0.08] px-3 py-2 text-[14px] text-[#ffd9db] ring-1 ring-inset ring-crimson/25">{result.error}</p>
      ) : (
        <KeyValue
          rows={[
            ['Ledger answer', <Badge tone={result.data.ledger.accepted ? 'ok' : 'crimson'}>{`HTTP ${result.status} · ${result.data.ledger.accepted ? 'Accepted' : 'Refused'}`}</Badge>],
            ['Credential source', <Badge tone={result.data.identity_source === 'RECOVERY_EPOCH' ? 'violet' : 'neutral'}>{humanize(result.data.identity_source)}</Badge>],
            ...(result.data.ledger.accepted
              ? ([
                  ['Subject', <Code>{result.data.ledger.authenticated_subject}</Code>],
                  ['Issuer', <Code>{result.data.ledger.issuer}</Code>],
                  ['Transaction', `#${result.data.ledger.transaction_id}`],
                ] as [string, ReactNode][])
              : ([['Reason', result.data.ledger.error ?? '—']] as [string, ReactNode][])),
          ]}
        />
      )}
      <p className="mt-3 text-[13px] text-faint">The workload caches a normal IAM token for up to 15 s and a recovery token for up to 60 s.</p>
    </Panel>
  )
}

/* ── Page ───────────────────────────────────────────────────────────── */

export function Recovery() {
  const s = useCoordinatorState()
  const { audit } = useBackend()
  const op = useOperation()
  const e = s.epoch
  const [authz, setAuthz] = useState<EpochAuthorizationResponse | null>(null)
  const [authzError, setAuthzError] = useState<string | null>(null)
  const [, tick] = useState(0)
  useEffect(() => {
    const id = setInterval(() => tick((n) => n + 1), 1000)
    return () => clearInterval(id)
  }, [])

  const key = `${e?.epoch_id}|${e?.status}|${e?.approved_peer_ids?.length}|${e?.revocation_state}`
  useEffect(() => {
    // No epoch: the endpoint would only answer 404, so do not ask.
    if (!e) {
      setAuthz(null)
      setAuthzError(null)
      return
    }
    const ctrl = new AbortController()
    coordinator
      .epochAuthorization(ctrl.signal)
      .then((r) => {
        setAuthz(r)
        setAuthzError(null)
      })
      .catch((err) => !ctrl.signal.aborted && setAuthzError(errorSummary(err)))
    return () => ctrl.abort()
  }, [key]) // eslint-disable-line react-hooks/exhaustive-deps

  const credentials = useMemo(
    () => (audit?.events ?? []).filter((ev) => ev.event_type === 'EMERGENCY_CREDENTIAL_ISSUED' && e && ev.epoch_id === e.epoch_id).length,
    [audit, e],
  )
  const usable = e && ['ACTIVE', 'DEGRADED', 'VOTING', 'AUTHORIZED', 'PROPOSED'].includes(e.status) && e.revocation_state === 'NONE' && fmtRemaining(e.expires_at) !== null
  const remaining = e ? fmtRemaining(e.expires_at) : null
  const stackState = !e ? 'idle' : e.status === 'ACTIVE' && e.revocation_state === 'NONE' ? 'active' : ENDED.includes(e.status) || e.revocation_state !== 'NONE' ? 'idle' : 'alert'

  return (
    <div>
      <PageHeader
        eyebrow="Recovery"
        title="Recovery Orchestration"
        description="Authorize and execute a trust recovery after an IAM compromise. Each step below is driven by the coordinator; this page only requests it and shows the answer."
        aside={
          <div className="flex flex-wrap gap-2">
            <Button
              variant="primary"
              busy={op.pending === 'declare'}
              disabled={op.disabled || Boolean(usable)}
              title={usable ? 'An epoch is already open' : undefined}
              onClick={() => void op.run('declare', 'Declare incident', () => coordinator.declare(), (r) => `Opened ${r.data.incident_id} with epoch ${r.data.epoch_id} for voting`)}
            >
              Request recovery
            </Button>
          </div>
        }
      />
      <div className="mb-6">
        <Outcome outcome={op.outcome} onDismiss={op.clear} />
      </div>

      <div className="glass-panel fade-in px-5 py-6 sm:px-8">
        <Stepper items={steps(s, credentials)} />
      </div>

      <div className="mt-6 grid items-start gap-6 lg:grid-cols-[minmax(0,0.9fr)_minmax(0,1.1fr)]">
        <Panel title="Recovery request" description={e ? 'From the current epoch' : undefined}>
          {e ? (
            <div className="flex gap-4">
              <span className="mt-1 flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-crimson/[0.12] text-crimson-soft ring-1 ring-inset ring-crimson/25">
                <Lock className="h-5 w-5" />
              </span>
              <KeyValue
                className="min-w-0 flex-1"
                rows={[
                  ['Incident', <Code>{e.incident_id}</Code>],
                  ['Reason', e.reason],
                  ['Initiator', e.initiator],
                  ['Requested', fmtDateTime(e.created_at)],
                  ['Primary IAM', <Badge tone={statusTone(s.primary_iam)}>{humanize(s.primary_iam)}</Badge>],
                ]}
              />
            </div>
          ) : (
            <Empty>No recovery has been requested. “Request recovery” opens a new epoch for voting (the backend requires a known-good trust capsule and {s.quorum.threshold} verified peers).</Empty>
          )}
        </Panel>
        <Approvals s={s} op={op} />
      </div>

      <div className="mt-6 grid items-start gap-6 lg:grid-cols-[minmax(0,1.1fr)_minmax(0,0.9fr)]">
        <Panel title="Recovery epoch" description="A time-bounded, isolated state for issuing temporary credentials">
          {e ? (
            <div className="grid items-center gap-6 md:grid-cols-[200px_minmax(0,1fr)]">
              <div className="flex justify-center">
                <LayerStack icon={<Clock3 className="h-8 w-8" strokeWidth={1.5} />} state={stackState} size={200} label={`Epoch ${e.epoch_id} is ${e.status}`} />
              </div>
              <KeyValue
                rows={[
                  ['Epoch ID', <Code>{e.epoch_id}</Code>],
                  ['Status', <span className="flex flex-wrap gap-2"><Badge tone={statusTone(e.status)}>{e.status}</Badge>{e.revocation_state !== 'NONE' && <Badge tone="crimson">{humanize(e.revocation_state)}</Badge>}</span>],
                  ['Started', fmtDateTime(e.created_at)],
                  ['Expires', `${fmtDateTime(e.expires_at)}${remaining ? ` · ${remaining} left` : ' · passed'}`],
                  ['Scope', `${list(e.authorized_workloads)} → ${list(e.authorized_resources)}`],
                  ['Credential TTL', `${e.maximum_credential_ttl_seconds} s maximum`],
                  ['Issuer key', <Code title={e.ephemeral_issuer_public_key}>{short(e.ephemeral_issuer_public_key, 14, 6)}</Code>],
                  ['Credentials', `${credentials} issued under this epoch`],
                ]}
              />
            </div>
          ) : (
            <Empty>No epoch.</Empty>
          )}
          {e && (
            <div className="mt-5 flex flex-wrap gap-2 border-t border-line pt-5">
              <Button
                size="sm"
                variant="danger"
                icon={<Flame className="h-4 w-4" />}
                busy={op.pending === 'burn'}
                disabled={op.disabled || e.revocation_state === 'BURNED'}
                onClick={() => {
                  if (!window.confirm(`Burn ${e.epoch_id}? The coordinator destroys the issuer key; no further credentials can be issued under this epoch.`)) return
                  void op.run('burn', 'Burn epoch', () => coordinator.action('burn-epoch'), () => `${e.epoch_id}: issuer private key destroyed`)
                }}
              >
                Burn epoch
              </Button>
            </div>
          )}
        </Panel>

        <div className="space-y-6">
          <Panel title="Signed authorization" description="GET /api/epoch/authorization">
            {authzError ? (
              <p className="text-[14px] text-crimson-soft">{authzError}</p>
            ) : !authz ? (
              <p className="text-[14px] text-muted">{e ? 'Loading…' : 'No epoch is open, so there is no authorization to sign.'}</p>
            ) : (
              <>
                <KeyValue rows={[['Authorization hash', <Code title={authz.authorization_hash}>{short(authz.authorization_hash, 16, 6)}</Code>], ['Trust snapshot', <Code title={authz.authorization.trust_snapshot_hash}>{short(authz.authorization.trust_snapshot_hash, 16, 6)}</Code>]]} />
                <h3 className="mt-4 text-[13.5px] text-muted">Peer signatures (Ed25519, epoch-vote domain)</h3>
                {authz.signatures && Object.keys(authz.signatures).length ? (
                  <ul className="mt-2 space-y-1.5">
                    {Object.entries(authz.signatures)
                      .sort(([a], [b]) => a.localeCompare(b))
                      .map(([peer, sig]) => (
                        <li key={peer} className="flex items-center justify-between gap-3 text-[13.5px]">
                          <span className="font-mono text-ink">{peer}</span>
                          <Code title={sig}>{short(sig, 18, 6)}</Code>
                        </li>
                      ))}
                  </ul>
                ) : (
                  <p className="mt-2 text-[14px] text-faint">No signatures yet.</p>
                )}
              </>
            )}
          </Panel>
          <Panel
            title="Automatic recovery"
            description={s.automation.reason || 'Coordinator autopilot'}
            actions={
              <Button size="sm" icon={<Power className="h-3.5 w-3.5" />} busy={op.pending === 'auto'} disabled={op.disabled} onClick={() => void op.run('auto', 'Toggle automatic recovery', () => coordinator.toggleAutonomy(), (r) => r.data.message)}>
                {s.automation.enabled ? 'Turn off' : 'Turn on'}
              </Button>
            }
          >
            <KeyValue
              rows={[
                ['State', <Badge tone={s.automation.enabled ? 'ok' : 'neutral'}>{s.automation.enabled ? 'On' : 'Off'}</Badge>],
                ['Selected signers', list(s.automation.selected_signers)],
                ['Signer changes', String(s.automation.switches)],
              ]}
            />
            <p className="mt-3 text-[13px] text-faint">When on, the coordinator declares and collects votes by itself as soon as the primary IAM is compromised.</p>
          </Panel>
        </div>
      </div>

      <div className="mt-6">
        <WorkloadTest />
      </div>
    </div>
  )
}
