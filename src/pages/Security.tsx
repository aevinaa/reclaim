import { Link } from 'react-router-dom'
import { ButtonLink } from '../components/Button'
import { DetailList, Figure, Masthead, PaperSheet, Section } from '../components/Panel'
import { DataTable } from '../components/DataTable'
import type { Column } from '../components/DataTable'
import { StatusText } from '../components/StatusBadge'
import { EventLog } from '../components/EventLog'
import { CheckSheet, HashChain, WitnessFan } from '../components/Verification'
import type { Check } from '../components/Verification'
import {
  auditChain,
  auditEntries,
  currentEpoch,
  DATA_SOURCE,
  events,
  isolatedPeers,
  peers,
  quorumRules,
  trustCapsule,
} from '../data/mockData'
import { fmtDateTime, fmtTime, titleCase } from '../lib/format'
import { shortHash } from '../lib/mockHash'
import { challengeTone, connectionTone, identityTone, toneText } from '../lib/status'
import type { AuditEntry, Peer } from '../types'

const MAX_CREDENTIAL_TTL = 120

/** Verification checks, each computed from the (mock) snapshot. */
function buildChecks(): Check[] {
  const valid = trustCapsule.witnesses.filter((w) => w.state === 'VALID')
  const invalid = trustCapsule.witnesses.filter((w) => w.state !== 'VALID')
  const signers = peers.filter((p) => p.vote === 'APPROVED')
  const quarantined = peers.filter((p) => p.identity === 'QUARANTINED')
  const excluded = peers.filter((p) => !p.eligible)
  const signerQuarantined = signers.some((s) => quarantined.includes(s))
  const lifetimeMin = (Date.parse(currentEpoch.expiresAt) - Date.parse(currentEpoch.declaredAt)) / 60000
  const withinWindow = Date.parse(DATA_SOURCE.snapshotAt) < Date.parse(currentEpoch.expiresAt) && lifetimeMin <= currentEpoch.maxLifetimeMinutes
  return [
    {
      id: 'C-01',
      statement: 'Trust Capsule carries at least three valid witness signatures',
      evidence: `${valid.length}/${trustCapsule.witnesses.length} valid${invalid.length ? ` · ${invalid.map((w) => w.peerId).join(', ')} invalidated` : ''}`,
      result: valid.length >= currentEpoch.threshold ? 'PASS' : 'FAIL',
    },
    {
      id: 'C-02',
      statement: 'Every audit entry commits to the hash of the one before it',
      evidence: `${auditChain.entries.toLocaleString('en-US')} entries · ${auditChain.brokenLinks} broken · head #${auditChain.headSeq} ${shortHash(auditChain.headHash, 6, 4)}`,
      result: auditChain.status === 'VERIFIED' && auditChain.brokenLinks === 0 ? 'PASS' : 'FAIL',
    },
    {
      id: 'C-03',
      statement: 'Every signer of the active epoch passed a fresh identity challenge',
      evidence: signers.map((s) => `${s.id} ${s.challengeResult.toLowerCase()} ${fmtTime(s.lastChallengeAt)}`).join(' · '),
      result: signers.every((s) => s.challengeResult === 'PASS') ? 'PASS' : 'FAIL',
    },
    {
      id: 'C-04',
      statement: 'No quarantined peer has signed the active epoch',
      evidence: `signers ${signers.map((s) => s.id).join(', ')} · quarantined ${quarantined.map((q) => q.id).join(', ') || 'none'}`,
      result: signerQuarantined ? 'FAIL' : 'PASS',
    },
    {
      id: 'C-05',
      statement: `Active epoch is inside its ${currentEpoch.maxLifetimeMinutes}-minute maximum lifetime`,
      evidence: `declared ${fmtTime(currentEpoch.declaredAt)} · expires ${fmtTime(currentEpoch.expiresAt)} · snapshot ${fmtTime(DATA_SOURCE.snapshotAt)}`,
      result: withinWindow ? 'PASS' : 'FAIL',
    },
    {
      id: 'C-06',
      statement: `Recovery credentials live no longer than ${MAX_CREDENTIAL_TTL} seconds`,
      evidence: `${currentEpoch.id} issues ${currentEpoch.credentialTtlSeconds} s credentials`,
      result: currentEpoch.credentialTtlSeconds <= MAX_CREDENTIAL_TTL ? 'PASS' : 'FAIL',
    },
    {
      id: 'C-07',
      statement: 'Peers that fail verification are excluded from signing',
      evidence: excluded.map((p) => `${p.id} ${p.challengeResult.toLowerCase()} → ${p.identity === 'QUARANTINED' ? 'quarantined' : 'excluded'}`).join(' · ') || 'all peers eligible',
      result: excluded.length ? 'ATTENTION' : 'PASS',
    },
  ]
}

export function Security() {
  const checks = buildChecks()
  const pass = checks.filter((c) => c.result === 'PASS').length
  const attention = checks.filter((c) => c.result === 'ATTENTION').length
  const fail = checks.filter((c) => c.result === 'FAIL').length
  const securityEvents = events.filter((e) => e.category === 'security' || e.category === 'identity')

  const peerCols: Column<Peer>[] = [
    { key: 'peer', header: 'Peer', render: (p) => <span className="font-mono text-ink">{p.id}</span> },
    { key: 'identity', header: 'Identity', render: (p) => <StatusText tone={identityTone[p.identity]}>{titleCase(p.identity)}</StatusText> },
    {
      key: 'challenge',
      header: 'Last challenge',
      render: (p) => (
        <span className="inline-flex items-baseline gap-2">
          <span className={p.challengeResult === 'PASS' ? 'text-ink' : toneText[challengeTone[p.challengeResult]]}>{titleCase(p.challengeResult)}</span>
          <span className="font-mono text-[12.5px] tabular text-muted">{fmtTime(p.lastChallengeAt)}Z</span>
        </span>
      ),
    },
    { key: 'conn', header: 'Connection', hideBelow: 'sm', render: (p) => <StatusText tone={connectionTone[p.connection]}>{titleCase(p.connection)}</StatusText> },
    { key: 'key', header: 'Registered key', hideBelow: 'lg', render: (p) => <span className="font-mono text-[12.5px] text-muted">ed25519:{shortHash(p.publicKey, 10, 4)}</span> },
    { key: 'eligible', header: 'Can sign', align: 'right', render: (p) => <span className={p.eligible ? 'text-ink' : 'text-muted'}>{p.eligible ? 'Yes' : 'No'}</span> },
  ]

  const auditCols: Column<AuditEntry>[] = [
    { key: 'seq', header: 'Seq', render: (a) => <span className="font-mono text-[12.5px] tabular text-muted">#{a.seq}</span> },
    { key: 'type', header: 'Event', render: (a) => <span className="font-mono text-[12.5px] text-ink">{a.type}</span> },
    { key: 'actor', header: 'Actor', hideBelow: 'lg', render: (a) => <span className="text-muted">{a.actor}</span> },
    { key: 'at', header: 'Time', hideBelow: 'sm', render: (a) => <span className="font-mono text-[12.5px] tabular text-muted">{fmtTime(a.at)}Z</span> },
    {
      key: 'link',
      header: 'Link',
      align: 'right',
      render: (a) => (
        <span title={`previous ${a.prevHash}`} className={`kicker ${a.linkVerified ? 'text-accent' : 'text-crit'}`}>
          {a.linkVerified ? 'Valid' : 'Broken'}
        </span>
      ),
    },
  ]

  return (
    <div className="space-y-20">
      <Masthead
        kicker="Verification sheet"
        size="lg"
        title={
          <>
            Evidence that
            <br />
            trust still holds.
          </>
        }
        lede={
          <p>
            Recovery is only as trustworthy as the reference it restores to, the record it keeps and the peers that sign it. Each check below is
            evaluated against the snapshot and cites its evidence.
          </p>
        }
      />

      {/* The inspection report: a dossier sheet with a compact cream evidence column */}
      <PaperSheet
        className="relative"
        header={[
          ['Report', 'RCL-VR-0915'],
          ['Subject', `${trustCapsule.workload} recovery`],
          ['Epoch', currentEpoch.id],
          ['Evaluated', `${fmtTime(DATA_SOURCE.snapshotAt)}Z`],
          ['Inspector', 'Automated · mock data'],
        ]}
      >
        <div className="grid lg:grid-cols-[19rem_minmax(0,1fr)]">
          <div className="border-b border-line px-7 py-8 lg:border-b-0 lg:border-r">
            <p className="text-[13px] font-medium text-faint">Verdict</p>
            <p className="display mt-3 text-[104px] leading-[0.85] tabular text-ink">
              {pass}
              <span className="text-faint">/{checks.length}</span>
            </p>
            <p className="mt-3 text-[15px] text-muted">checks pass</p>
            <p
              className={`mt-6 inline-flex items-center gap-2 rounded-full px-4 py-1.5 text-[15px] font-semibold ${fail ? 'bg-crit/15 text-crit' : 'bg-accent/15 text-accent'}`}
            >
              <span className={`h-2 w-2 rounded-full ${fail ? 'bg-crit' : 'bg-accent'}`} aria-hidden />
              {fail ? 'Not verified' : 'Verified'}
            </p>
            <p className="mt-2.5 text-[13px] text-faint">
              {pass} pass · <span className={attention ? 'text-warn' : ''}>{attention} attention</span> · {fail} fail
            </p>

            <p className="mt-9 text-[13px] font-medium text-faint">Witness signatures</p>
            <ol className="mt-3 grid grid-cols-5 gap-2" aria-label="Capsule witness signatures">
              {trustCapsule.witnesses.map((w) => {
                const ok = w.state === 'VALID'
                return (
                  <li key={w.peerId} className="text-center" title={`${w.peerId}: ${w.note}`}>
                    <svg viewBox="0 0 40 28" className="h-7 w-full" aria-hidden>
                      <rect x="0.5" y="0.5" width="39" height="27" rx="7" fill={ok ? 'rgb(255 255 255 / 0.04)' : 'rgb(217 96 78 / 0.1)'} stroke={ok ? 'rgb(255 255 255 / 0.14)' : '#d9604e'} />
                      {ok ? (
                        <path d="M6 18 C 10 8, 13 8, 15 16 S 20 22, 23 12 S 30 8, 34 15" fill="none" stroke="#f0eadf" strokeWidth="1.4" strokeLinecap="round" />
                      ) : (
                        <path d="M12 7 L28 21 M28 7 L12 21" stroke="#d9604e" strokeWidth="1.6" />
                      )}
                    </svg>
                    <span className={`mt-1 block font-mono text-[10.5px] ${ok ? 'text-ink' : 'text-crit'}`}>{w.peerId.replace('peer-', 'P')}</span>
                  </li>
                )
              })}
            </ol>
          </div>
          <div className="min-w-0 px-5 py-6 sm:px-7">
            <p className="mb-3 text-[13px] text-faint">Checks · each verdict is computed from the snapshot</p>
            <CheckSheet checks={checks} />
          </div>
        </div>
      </PaperSheet>

      <Section index="03" title="Trust Capsule" description={`${trustCapsule.id} · the known-good reference for ${trustCapsule.workload}, witnessed ${fmtDateTime(trustCapsule.createdAt)}`}>
        <div className="grid gap-x-14 gap-y-10 xl:grid-cols-[minmax(0,1.35fr)_minmax(0,1fr)]">
          <Figure label="Fig. 4" caption="Witness signatures over the capsule hash" meta={`min ${currentEpoch.threshold} valid`} bodyClassName="px-3 py-4">
            <WitnessFan capsule={trustCapsule} required={currentEpoch.threshold} />
          </Figure>
          <DetailList
            labelWidth="8rem"
            items={[
              { label: 'Status', value: <span className={trustCapsule.status === 'KNOWN_GOOD' ? 'text-accent' : 'text-crit'}>{titleCase(trustCapsule.status)}</span> },
              { label: 'Workload', value: trustCapsule.workload },
              { label: 'Policy', value: trustCapsule.policyVersion },
              { label: 'Capsule hash', value: shortHash(trustCapsule.hash, 16, 8), mono: true },
              { label: 'Image', value: shortHash(trustCapsule.imageDigest, 18, 6), mono: true },
              { label: 'Config', value: shortHash(trustCapsule.configDigest, 18, 6), mono: true },
            ]}
          />
        </div>
      </Section>

      <Section
        index="04"
        title="Audit chain"
        description={`${auditChain.entries.toLocaleString('en-US')} hash-linked entries · ${auditChain.brokenLinks} broken links · signed by ${auditChain.signer}`}
      >
        <Figure label="Fig. 5" caption="The five newest entries, linked by previous-hash" meta={`Head #${auditChain.headSeq}`} bodyClassName="px-5 py-6">
          <HashChain entries={auditEntries.slice(0, 5)} />
        </Figure>
        <div className="mt-12 grid gap-x-16 gap-y-12 xl:grid-cols-[minmax(0,1.3fr)_minmax(0,1fr)]">
          <div className="min-w-0">
            <p className="eyebrow mb-3 text-faint">Latest entries</p>
            <DataTable caption="Latest audit entries" columns={auditCols} rows={auditEntries} rowKey={(a) => String(a.seq)} dense />
          </div>
          <div className="min-w-0">
            <p className="eyebrow mb-1 text-faint">Security events</p>
            <EventLog events={securityEvents} maxHeight="34rem" />
          </div>
        </div>
      </Section>

      <Section
        index="05"
        title="Peer verification"
        description="Each peer proves its identity by signing a fresh challenge with its registered key."
        action={
          <ButtonLink to="/peers" size="sm" arrow>
            Open the trust mesh
          </ButtonLink>
        }
      >
        <DataTable caption="Peer verification" columns={peerCols} rows={peers} rowKey={(p) => p.id} />
      </Section>

      <div className="grid gap-x-16 gap-y-16 lg:grid-cols-[minmax(0,1fr)_minmax(0,1.15fr)]">
        <Section index="06" title="Isolated peers" description="Excluded from signing until the stated condition is met">
          <ul className="space-y-7">
            {isolatedPeers.map((i) => {
              const quarantined = i.reason.startsWith('Quarantined')
              return (
                <li key={i.peerId} className={`border-l-2 pl-5 ${quarantined ? 'border-crit' : 'border-warn'}`}>
                  <p className="flex flex-wrap items-baseline gap-x-3">
                    <Link to={`/peers?peer=${i.peerId}`} className="font-mono text-[17px] text-ink transition-colors duration-[var(--dur-control)] hover:text-accent">
                      {i.peerId}
                    </Link>
                    <span className="kicker text-faint">since {fmtTime(i.since)}Z</span>
                  </p>
                  <p className={`mt-1.5 text-[15px] ${quarantined ? 'text-crit' : 'text-warn'}`}>{i.reason}</p>
                  <p className="mt-1 text-[14px] text-muted">{i.action}.</p>
                  <p className="mt-1 text-[14px] text-muted">
                    <span className="eyebrow mr-2 text-faint">Lifted by</span>
                    <span className="text-ink">{i.liftedBy.toLowerCase()}</span>
                  </p>
                </li>
              )
            })}
          </ul>
        </Section>

        <Section index="07" title="Quorum requirements" description="Rules every recovery must satisfy">
          <dl className="border-t border-line-strong">
            {quorumRules.map((r, n) => (
              <div key={r.label} className="grid grid-cols-[2rem_minmax(0,1fr)_auto] gap-x-4 gap-y-0.5 border-b border-line py-3">
                <dt className="row-span-2 font-mono text-[11.5px] text-faint">R{n + 1}</dt>
                <dt className="text-[15px] text-ink">{r.label}</dt>
                <dd className="text-right font-mono text-[13.5px] text-ink">{r.value}</dd>
                <dd className="col-span-2 col-start-2 text-[13.5px] text-muted">{r.note}</dd>
              </div>
            ))}
          </dl>
        </Section>
      </div>
    </div>
  )
}
