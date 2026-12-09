import { Link } from 'react-router-dom'
import { ButtonLink } from '../components/Button'
import { ArrowLink, BlueprintPanel, PaperSheet, Section, SheetStrip } from '../components/Panel'
import { QuorumMark } from '../components/QuorumMark'
import { Metric } from '../components/Metric'
import { EventLog } from '../components/EventLog'
import { StageStrip } from '../components/Progression'
import { SeverityMeter } from '../components/IncidentTrack'
import { currentEpoch, DATA_SOURCE, events, iamStatus, incidents, peers, recoveryStages, systemHealth } from '../data/mockData'
import { fmtTime, titleCase } from '../lib/format'
import { nodesFromPeers } from '../lib/topology'
import { iamTone, severityTone, toneText } from '../lib/status'

const stripe: Record<string, string> = { crit: 'bg-crit', warn: 'bg-warn', info: 'bg-info', neutral: 'bg-faint', ok: 'bg-accent' }

export function Overview() {
  const signers = peers.filter((p) => p.vote === 'APPROVED')
  const eligible = peers.filter((p) => p.eligible).length
  const quarantined = peers.filter((p) => p.identity === 'QUARANTINED')
  const unreachable = peers.filter((p) => p.identity !== 'QUARANTINED' && (p.connection === 'PARTITIONED' || p.connection === 'OFFLINE'))
  const active = incidents.filter((i) => i.status !== 'RESOLVED')
  const stageIndex = recoveryStages.findIndex((s) => s.state === 'active')
  const stage = recoveryStages[stageIndex]
  const met = signers.length >= currentEpoch.threshold

  return (
    <div className="space-y-20">
      <div>
        <SheetStrip />

        {/* HERO — the recovery status on the drawing board */}
        <BlueprintPanel className="mt-8" cols={12} rows={6} bodyClassName="pb-28">
          <div className="grid items-center lg:grid-cols-[minmax(0,1fr)_minmax(0,500px)]">
            <div className="relative z-0 min-w-0 px-6 pt-8 sm:px-10 lg:pt-12">
              <p className="flex items-center gap-2.5 text-[14px] font-medium text-warn">
                <span className="h-2 w-2 rounded-full bg-warn" aria-hidden />
                {titleCase(systemHealth.state)} · system status
              </p>
              <h2 className="display mt-5 text-[46px] text-ink sm:text-[68px] xl:text-[80px]">
                Recovery
                <br />
                in progress.
              </h2>
              <p className="mt-6 max-w-[33rem] text-[19px] leading-[1.55] tracking-[-0.012em] text-[#a9bcc6]">
                IAM can no longer be trusted. Since {fmtTime(currentEpoch.declaredAt)}Z, access for <span className="text-ink">{currentEpoch.workload}</span> is
                authorized by independent peers under <span className="font-mono text-ink">{currentEpoch.id}</span>.
              </p>

              {/* One quiet fact line, then the two next steps */}
              <p className="mt-8 flex flex-wrap items-baseline gap-x-3 gap-y-1 text-[15px] text-muted">
                <span className="text-[28px] font-semibold tracking-[-0.03em] text-ink">
                  {signers.length}
                  <span className="text-faint">/{peers.length}</span>
                </span>
                <span>signatures</span>
                <span className={met ? 'text-accent' : 'text-warn'}>· threshold {currentEpoch.threshold} {met ? 'met' : 'not met'}</span>
                <span className="font-mono text-[13.5px] text-faint">{signers.map((p) => p.id).join('  ')}</span>
              </p>
              <div className="mt-8 flex flex-wrap gap-3">
                <ButtonLink to="/incidents" variant="primary">
                  Review {active.length} open incidents
                </ButtonLink>
                <ButtonLink to="/peers" arrow>
                  Inspect the trust mesh
                </ButtonLink>
              </div>
            </div>

            <div className="relative z-10 px-6 pt-4 lg:-ml-28 lg:pr-8 lg:pt-10">
              <QuorumMark nodes={nodesFromPeers(peers)} className="mx-auto max-w-[540px]" />
              <p className="mt-1 text-center text-[13px] text-[#6f93a5]">Fig. 1 · The quorum. The teal plane spans the peers that signed.</p>
            </div>
          </div>
        </BlueprintPanel>

        {/* Paper status slip overlapping the board */}
        <PaperSheet
          className="relative z-10 mx-3 -mt-16 sm:mx-8 lg:mx-14"
          header={[
            ['Status slip', 'RCL-ST-0915'],
            ['Incident', currentEpoch.incidentId],
            ['Snapshot', `${fmtTime(DATA_SOURCE.snapshotAt)}Z`],
            ['Source', 'Mock — not live'],
          ]}
        >
          <dl className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 [&>*]:border-line-strong [&>*]:px-6 [&>*]:py-6 sm:[&>*:nth-child(odd)]:border-r xl:[&>*]:border-r xl:[&>*:last-child]:border-r-0 [&>*:nth-child(n+2)]:border-t sm:[&>*:nth-child(2)]:border-t-0 xl:[&>*]:border-t-0">
            <Metric index="A" label="Identity provider" value={titleCase(iamStatus.state)} tone={iamTone[iamStatus.state]} sub={`Issuer key mismatch · ${fmtTime(iamStatus.detectedAt)}Z`} />
            <Metric
              index="B"
              label="Recovery Epoch"
              value={<span className="font-mono text-[21px] font-medium tracking-normal">{currentEpoch.id}</span>}
              sub={`Active until ${fmtTime(currentEpoch.expiresAt)}Z`}
            />
            <Metric index="C" label="Scope" value={<span className="text-[21px]">{currentEpoch.workload}</span>} sub={`${currentEpoch.scope.join(', ')} · ${currentEpoch.credentialTtlSeconds} s credentials`} />
            <Metric
              index="D"
              label="Eligible signers"
              value={
                <>
                  {eligible}
                  <span className="text-faint">/{peers.length}</span>
                </>
              }
              sub={
                <span>
                  {quarantined.map((p) => (
                    <span key={p.id} className="text-crit">
                      {p.id} quarantined
                    </span>
                  ))}
                  {quarantined.length > 0 && unreachable.length > 0 && ' · '}
                  {unreachable.map((p) => (
                    <span key={p.id} className="text-warn">
                      {p.id} {p.connection.toLowerCase()}
                    </span>
                  ))}
                </span>
              }
            />
          </dl>
        </PaperSheet>
      </div>

      <div className="grid gap-x-16 gap-y-20 lg:grid-cols-[minmax(0,1.5fr)_minmax(0,1fr)]">
        <div className="min-w-0 space-y-20">
          <Section index="02" title="Needs attention" description={`${active.length} incidents are not resolved`} action={<ArrowLink to="/incidents">Open the register</ArrowLink>}>
            <ul className="space-y-3">
              {active.map((i, n) => {
                const tone = severityTone[i.severity]
                return (
                  <li key={i.id}>
                    <Link
                      to={`/incidents?id=${i.id}`}
                      className="lift group relative grid grid-cols-[auto_minmax(0,1fr)_auto] items-center gap-x-5 overflow-hidden rounded-2xl bg-white/[0.03] py-5 pl-0 pr-6 ring-1 ring-white/[0.05] hover:bg-white/[0.05]"
                    >
                      <span className={`my-4 w-[3px] self-stretch rounded-full ${stripe[tone]}`} aria-hidden />
                      <span className="flex min-w-0 items-center gap-5">
                        <span className="hidden w-8 font-mono text-[15px] font-medium text-faint sm:block" aria-hidden>
                          {String(n + 1).padStart(2, '0')}
                        </span>
                        <span className="min-w-0">
                          <span className="flex items-center gap-3">
                            <SeverityMeter severity={i.severity} />
                            <span className={`kicker ${tone === 'crit' || tone === 'warn' ? toneText[tone] : 'text-muted'}`}>{i.severity}</span>
                            <span className="kicker text-faint">· {titleCase(i.status)}</span>
                          </span>
                          <span className="mt-1.5 block truncate text-[18px] text-ink">{i.title}</span>
                          <span className="mt-1 block truncate font-mono text-[12px] text-faint">
                            {i.id} · {i.components.join(' · ')}
                          </span>
                        </span>
                      </span>
                      <span className="text-right">
                        <span className="display block text-[30px] tabular text-ink">{fmtTime(i.detectedAt).slice(0, 5)}</span>
                        <span className="block text-[12.5px] text-faint">Detected</span>
                      </span>
                    </Link>
                  </li>
                )
              })}
            </ul>
          </Section>

          <Section index="03" title="Recovery progression" action={<ArrowLink to="/recovery">Follow the journey</ArrowLink>}>
            <StageStrip
              stages={recoveryStages}
              caption={
                stage && (
                  <>
                    <span className="text-warn">Stage {String(stageIndex + 1).padStart(2, '0')}</span> <span className="text-ink">{stage.title}.</span> {stage.description}
                  </>
                )
              }
            />
          </Section>
        </div>

        <Section index="04" title="Activity" description="Latest events, newest first">
          <EventLog events={events.slice(0, 9)} />
        </Section>
      </div>
    </div>
  )
}
