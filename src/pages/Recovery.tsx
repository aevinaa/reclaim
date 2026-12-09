import { Link } from 'react-router-dom'
import { ButtonLink } from '../components/Button'
import { DataTable } from '../components/DataTable'
import type { Column } from '../components/DataTable'
import { BlueprintPanel, Figure, Masthead, Section, TitleBlock } from '../components/Panel'
import { QuorumMeter } from '../components/QuorumMeter'
import { RecoveryJourney, RecoveryProgression } from '../components/Progression'
import { currentEpoch, DATA_SOURCE, incidents, peers, recoveryAttempts, recoveryStages, trustCapsule, votes } from '../data/mockData'
import { fmtDate, fmtDuration, fmtTime } from '../lib/format'
import { shortHash } from '../lib/mockHash'
import { attemptTone, toneText } from '../lib/status'
import type { RecoveryAttempt, RecoveryEpoch, RecoveryStage } from '../types'

/**
 * The epoch's lifetime drawn as a measured scale: elapsed time at the
 * snapshot, minute graduations, and the instants at which stages completed.
 */
function EpochWindow({ epoch, snapshotAt, stages }: { epoch: RecoveryEpoch; snapshotAt: string; stages: RecoveryStage[] }) {
  const start = Date.parse(epoch.declaredAt)
  const end = Date.parse(epoch.expiresAt)
  const span = end - start
  const at = (iso: string) => Math.min(100, Math.max(0, ((Date.parse(iso) - start) / span) * 100))
  const pct = at(snapshotAt)
  const minutes = Math.round(span / 60000)
  const marks = stages.filter((s) => s.at && Date.parse(s.at) >= start)
  return (
    <div className="px-5 pb-6 pt-6 sm:px-8">
      <div className="flex flex-wrap items-end justify-between gap-x-10 gap-y-4">
        <p>
          <span className="display text-[48px] text-ink tabular">{fmtDuration(snapshotAt, epoch.expiresAt)}</span>
          <span className="kicker ml-3 text-muted">remaining at snapshot</span>
        </p>
        <p className="kicker text-faint">
          {fmtDuration(epoch.declaredAt, snapshotAt)} of {minutes} min elapsed · max lifetime {epoch.maxLifetimeMinutes} min
        </p>
      </div>

      <div className="relative mt-10" role="img" aria-label={`Epoch window: ${pct.toFixed(0)} percent elapsed at snapshot; expires ${fmtTime(epoch.expiresAt)}`}>
        {/* stage instants */}
        <div className="absolute -top-6 left-0 right-0 h-5">
          {marks.map((s) => (
            <span key={s.key} className={`absolute bottom-0 h-3 w-px ${s.state === 'active' ? 'bg-warn' : 'bg-accent/70'}`} style={{ left: `${at(s.at as string)}%` }} title={`${s.title} ${fmtTime(s.at as string)}Z`} />
          ))}
          <span className="kicker absolute bottom-4 left-0 whitespace-nowrap text-[10px] text-faint">Stage completions</span>
        </div>
        <div className="h-[6px] bg-surface-2" />
        <div className="absolute inset-y-0 left-0 h-[6px] bg-accent" style={{ width: `${pct}%` }} />
        <div className="absolute -bottom-3 -top-3 w-px bg-ink" style={{ left: `${pct}%` }}>
          <span className="kicker absolute -top-5 left-2 whitespace-nowrap text-ink">Snapshot {fmtTime(snapshotAt)}Z</span>
        </div>
      </div>

      <div className="relative mt-3 h-9 font-mono text-[11.5px] text-faint">
        {Array.from({ length: minutes + 1 }, (_, m) => (
          <span
            key={m}
            className={`absolute top-0 ${m === 0 ? '' : m === minutes ? '-translate-x-full text-right' : '-translate-x-1/2 text-center'}`}
            style={{ left: `${(m / minutes) * 100}%` }}
          >
            <span className={`block w-px bg-line-strong ${m % 5 === 0 ? 'h-3' : 'h-1.5'} ${m === 0 ? '' : m === minutes ? 'ml-auto' : 'mx-auto'}`} />
            <span className="mt-1 block">{m === 0 ? `${fmtTime(epoch.declaredAt).slice(0, 5)}` : m === minutes ? `${fmtTime(epoch.expiresAt).slice(0, 5)}` : `+${m}`}</span>
          </span>
        ))}
      </div>
    </div>
  )
}

export function Recovery() {
  const incident = incidents.find((i) => i.id === currentEpoch.incidentId)
  const signed = votes.filter((v) => v.status === 'APPROVED')
  const lastSig = signed.map((v) => v.at ?? '').sort().pop()
  // What each connection between stages changed, derived from the snapshot.
  const transitions = [
    'IAM UNTRUSTED',
    'EPOCH PENDING',
    `${peers.filter((p) => p.eligible).length} OF 5 ELIGIBLE`,
    `${signed.length} SIGNATURES COLLECTED`,
    `THRESHOLD ${currentEpoch.threshold} MET`,
    `EPOCH ${currentEpoch.state}`,
    `CAPSULE ${trustCapsule.status.replace('_', ' ')}`,
  ]

  const attemptColumns: Column<RecoveryAttempt>[] = [
    { key: 'id', header: 'Epoch', render: (a) => <span className="font-mono text-[13.5px] text-ink">{a.epochId}</span> },
    { key: 'trigger', header: 'Trigger', wrap: true, className: 'min-w-[12rem]', render: (a) => <span className="text-ink">{a.trigger}</span> },
    {
      key: 'declared',
      header: 'Declared',
      hideBelow: 'sm',
      render: (a) => (
        <span className="font-mono text-[12.5px] tabular text-muted">
          {fmtDate(a.declaredAt)} {fmtTime(a.declaredAt).slice(0, 5)}Z
        </span>
      ),
    },
    { key: 'duration', header: 'Lasted', hideBelow: 'md', render: (a) => <span className="text-muted">{a.endedAt ? fmtDuration(a.declaredAt, a.endedAt) : 'ongoing'}</span> },
    { key: 'sigs', header: 'Sig.', align: 'right', render: (a) => <span className="font-mono text-[13.5px] tabular text-ink">{a.signatures}/5</span> },
    {
      key: 'outcome',
      header: 'Outcome',
      render: (a) => {
        const tone = attemptTone[a.outcome]
        return <span className={`kicker ${tone === 'crit' || tone === 'warn' ? toneText[tone] : a.outcome === 'IN_PROGRESS' ? 'text-accent' : 'text-muted'}`}>{a.outcome.replace('_', ' ')}</span>
      },
    },
    { key: 'note', header: 'Notes', hideBelow: 'xl', wrap: true, className: 'min-w-[18rem]', render: (a) => <span className="text-[13.5px] text-muted">{a.note}</span> },
  ]

  return (
    <div className="space-y-16">
      <Masthead
        kicker="Recovery epoch — active"
        tone="ok"
        size="lg"
        title={<span className="font-mono font-medium tracking-[-0.05em]">{currentEpoch.id}</span>}
        lede={
          <p>
            Authorized by {signed.map((v) => v.peerId).join(', ')} at {lastSig ? fmtTime(lastSig) : '—'}Z in response to{' '}
            {incident ? (
              <Link to={`/incidents?id=${incident.id}`} className="font-mono text-[15.5px] text-ink underline decoration-line-strong underline-offset-4 transition-[text-decoration-color] duration-[var(--dur-control)] hover:decoration-ink">
                {incident.id}
              </Link>
            ) : (
              'an incident'
            )}
            {incident ? ` (${incident.title})` : ''}. It grants <span className="text-ink">{currentEpoch.workload}</span> access to {currentEpoch.scope.join(' and ')} through{' '}
            {currentEpoch.credentialTtlSeconds}-second credentials, and nothing else.
          </p>
        }
        aside={
          <TitleBlock
            heading="Epoch terms"
            className="xl:w-[320px]"
            rows={[
              ['Threshold', `${currentEpoch.threshold} of ${currentEpoch.totalPeers} peers`],
              ['Lifetime', `${currentEpoch.maxLifetimeMinutes} min maximum`],
              ['Credential', `${currentEpoch.credentialTtlSeconds} s TTL`],
              ['Scope', currentEpoch.scope.join(', ')],
              ['Snapshot', shortHash(currentEpoch.snapshotHash, 10, 4)],
              ['Issuer', shortHash(currentEpoch.issuerKey, 10, 4)],
            ]}
          />
        }
      >
        <div className="mt-9 flex flex-wrap gap-3">
          {incident && (
            <ButtonLink to={`/incidents?id=${incident.id}`} arrow>
              Open the incident
            </ButtonLink>
          )}
          <ButtonLink to="/peers" arrow>
            See who signed
          </ButtonLink>
        </div>
      </Masthead>

      <BlueprintPanel
        label="Fig. 3"
        caption="Recovery journey — each connection is labelled with the state it produced"
        meta={`${recoveryStages.filter((s) => s.state === 'complete').length}/${recoveryStages.length} complete`}
        cols={13}
        rows={4}
        className="hidden md:block"
        bodyClassName="px-4 py-6"
      >
        <RecoveryJourney stages={recoveryStages} origin={recoveryStages[0].at as string} transitions={transitions} />
      </BlueprintPanel>

      <Figure label="Fig. 4" caption="Epoch window — declared, snapshot and expiry on a ten-minute scale" meta={`Declared ${fmtTime(currentEpoch.declaredAt)}Z`}>
        <EpochWindow epoch={currentEpoch} snapshotAt={DATA_SOURCE.snapshotAt} stages={recoveryStages} />
      </Figure>

      <div className="grid gap-x-16 gap-y-16 lg:grid-cols-[minmax(0,1.5fr)_minmax(0,1fr)]">
        <Section
          index="02"
          title="Stage log"
          description={`${recoveryStages.filter((s) => s.state === 'complete').length} of ${recoveryStages.length} stages complete · times are UTC and T+ from detection`}
        >
          <RecoveryProgression stages={recoveryStages} origin={recoveryStages[0].at as string} />
        </Section>

        <div className="min-w-0 space-y-16 lg:pt-0">
          <Section index="03" title="Quorum" description="Independent Ed25519 signatures over the recovery request">
            <QuorumMeter slots={votes.map((v) => ({ peerId: v.peerId, status: v.status }))} threshold={currentEpoch.threshold} />
            <ol className="mt-8 border-t border-line-strong">
              {votes.map((v, n) => (
                <li key={v.peerId} className="grid grid-cols-[1.75rem_4.25rem_minmax(0,1fr)_auto] items-baseline gap-x-3 border-b border-line py-3 text-[14.5px]">
                  <span className="font-mono text-[11.5px] text-faint">{String(n + 1).padStart(2, '0')}</span>
                  <span className="font-mono text-ink">{v.peerId}</span>
                  <span className={`min-w-0 truncate ${v.status === 'APPROVED' ? 'text-ink' : v.status === 'NO_RESPONSE' ? 'text-warn' : 'text-muted'}`}>
                    {v.status === 'APPROVED' ? 'Signed' : v.note}
                  </span>
                  <span className="text-right font-mono text-[12px] leading-5 text-muted">
                    {v.at ? `${fmtTime(v.at)}Z` : '—'}
                    {v.digest && <span className="block text-faint">{shortHash(v.digest, 6, 4)}</span>}
                  </span>
                </li>
              ))}
            </ol>
            <p className="mt-3 text-[13.5px] text-faint">One vote per peer per epoch. A peer cannot approve its own recovery.</p>
          </Section>
        </div>
      </div>

      <Section index="04" title="Attempts register" description="This epoch and the ones before it">
        <DataTable caption="Recovery attempts" columns={attemptColumns} rows={recoveryAttempts} rowKey={(a) => a.epochId} />
      </Section>
    </div>
  )
}
