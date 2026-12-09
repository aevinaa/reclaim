import { useSearchParams } from 'react-router-dom'
import { X } from 'lucide-react'
import { Line, LineChart, ResponsiveContainer, Tooltip, YAxis } from 'recharts'
import { PeerTopology, TopologyLegend } from '../components/PeerTopology'
import { DepthStage } from '../components/DepthStage'
import { DataTable } from '../components/DataTable'
import type { Column } from '../components/DataTable'
import { BlueprintPanel, DetailList, Masthead, PaperSheet, Section, TitleBlock } from '../components/Panel'
import { StatusText } from '../components/StatusBadge'
import { EventLog } from '../components/EventLog'
import { ButtonLink, IconButton } from '../components/Button'
import { currentEpoch, DATA_SOURCE, eventsForPeer, incidents, PEER_IDS, peerLinks, peers } from '../data/mockData'
import { fmtTime, titleCase } from '../lib/format'
import { shortHash } from '../lib/mockHash'
import { nodesFromPeers } from '../lib/topology'
import { useMediaQuery } from '../lib/useMediaQuery'
import { challengeTone, connectionTone, identityTone, witnessTone } from '../lib/status'
import type { Peer, PeerId, Tone } from '../types'

const isPeerId = (v: string | null): v is PeerId => v !== null && (PEER_IDS as string[]).includes(v)

function peerState(p: Peer): { tone: Tone; text: string } {
  if (p.identity === 'QUARANTINED') return { tone: 'crit', text: 'Quarantined · isolated from the mesh' }
  if (p.identity !== 'VERIFIED') return { tone: identityTone[p.identity], text: titleCase(p.identity) }
  if (p.connection === 'ONLINE') return { tone: 'ok', text: 'Verified · online' }
  return { tone: connectionTone[p.connection], text: `Verified · ${p.connection.toLowerCase()}` }
}

function VoteCell({ p }: { p: Peer }) {
  if (p.vote === 'APPROVED') return <span className="text-ink">Signed {p.voteAt && <span className="font-mono text-[13px] text-muted">{fmtTime(p.voteAt)}</span>}</span>
  if (p.vote === 'NO_RESPONSE') return <span className="text-warn">No response</span>
  return <span className="text-muted">{titleCase(p.vote)}</span>
}

export function PeerNetwork() {
  const [params, setParams] = useSearchParams()
  const small = useMediaQuery('(max-width: 639px)')
  const raw = params.get('peer')
  const selectedId = isPeerId(raw) ? raw : null
  const selected = peers.find((p) => p.id === selectedId) ?? null

  const select = (id: PeerId | null) => {
    const next = new URLSearchParams(params)
    if (id && id !== selectedId) next.set('peer', id)
    else next.delete('peer')
    setParams(next, { replace: true })
  }

  const eligible = peers.filter((p) => p.eligible)
  const quarantined = peers.filter((p) => p.identity === 'QUARANTINED')
  const unreachable = peers.filter((p) => p.identity !== 'QUARANTINED' && !p.eligible)

  const columns: Column<Peer>[] = [
    { key: 'id', header: 'Peer', render: (p) => <span className="font-mono text-ink">{p.id}</span> },
    { key: 'conn', header: 'Connection', render: (p) => <StatusText tone={connectionTone[p.connection]}>{titleCase(p.connection)}</StatusText> },
    { key: 'identity', header: 'Identity', render: (p) => <StatusText tone={identityTone[p.identity]}>{titleCase(p.identity)}</StatusText> },
    { key: 'eligible', header: 'Can sign', render: (p) => <span className={p.eligible ? 'text-ink' : 'text-muted'}>{p.eligible ? 'Yes' : 'No'}</span> },
    { key: 'vote', header: 'Current epoch', render: (p) => <VoteCell p={p} /> },
    {
      key: 'challenge',
      header: 'Last challenge',
      hideBelow: '2xl',
      render: (p) => (
        <span className="inline-flex items-baseline gap-2">
          <span className={p.challengeResult === 'PASS' ? 'text-ink' : challengeTone[p.challengeResult] === 'crit' ? 'text-crit' : 'text-warn'}>
            {titleCase(p.challengeResult)}
          </span>
          <span className="font-mono text-[13px] text-muted tabular">{fmtTime(p.lastChallengeAt)}</span>
        </span>
      ),
    },
    {
      key: 'latency',
      header: 'Latency',
      align: 'right',
      hideBelow: '2xl',
      render: (p) => <span className="font-mono text-[13px] tabular text-muted">{p.latencyMs === null ? '—' : `${p.latencyMs} ms`}</span>,
    },
  ]

  return (
    <div className="space-y-16">
      <Masthead
        kicker="Five peers · threshold three"
        title="Trust mesh."
        lede={
          <p>
            {eligible.length} of {peers.length} peers can sign.{' '}
            {quarantined.map((p) => (
              <span key={p.id}>
                <span className="font-mono text-[15.5px] text-crit">{p.id}</span> signed conflicting statements and has been ejected from the mesh.{' '}
              </span>
            ))}
            {unreachable.map((p) => (
              <span key={p.id}>
                <span className="font-mono text-[15.5px] text-warn">{p.id}</span> is {p.connection.toLowerCase()} and missed the recovery challenge.{' '}
              </span>
            ))}
            Identity is proven by signing a fresh Ed25519 challenge.
          </p>
        }
        aside={
          <TitleBlock
            heading="Mesh record"
            className="xl:w-[300px]"
            rows={[
              ['Peers', `${peers.length}`],
              ['Verified', `${peers.filter((p) => p.identity === 'VERIFIED').length} of ${peers.length}`],
              ['Eligible', `${eligible.length} of ${peers.length}`],
              ['Signatures', `${peers.filter((p) => p.vote === 'APPROVED').length} · threshold ${currentEpoch.threshold}`],
              ['Epoch', currentEpoch.id],
            ]}
          />
        }
      />

      <div className="grid gap-x-8 gap-y-10 xl:grid-cols-[minmax(0,1fr)_minmax(0,360px)]">
        <div className="min-w-0 space-y-16">
        <BlueprintPanel
          label="Fig. 2"
          caption="Trust mesh schematic · signatures in, unanswered challenges out"
          cols={12}
          rows={8}
          className="xl:self-start"
          bodyClassName="px-3 pb-6 pt-4 sm:px-8"
        >
          <DepthStage>
            <PeerTopology
              nodes={nodesFromPeers(peers)}
              links={peerLinks}
              threshold={currentEpoch.threshold}
              selectedId={selectedId}
              onSelect={(id) => select(id)}
              className="mx-auto max-w-[780px]"
              compact={small}
              ground="#101e29"
            />
          </DepthStage>
          <div className="mx-6 mt-2 border-t border-white/[0.06] pb-2 pt-5">
            <TopologyLegend />
          </div>
        </BlueprintPanel>
        <Section index="02" title="Peer register" description="Identity, reachability and participation in the current epoch">
          <DataTable caption="Peers" columns={columns} rows={peers} rowKey={(p) => p.id} selectedKey={selectedId} onRowClick={(p) => select(p.id)} />
        </Section>
        </div>

        <aside className="relative z-10 min-w-0 xl:sticky xl:top-24 xl:self-start" aria-live="polite">
          <PaperSheet
            header={[
              ['Inspection', 'Peer · Fig. 2'],
              ['Ref', selected ? selected.id : '—'],
              ['At', `${fmtTime(DATA_SOURCE.snapshotAt)}Z`],
            ]}
            bodyClassName="px-6 pb-6"
          >
            {selected ? (
              <PeerDetails key={selected.id} peer={selected} onClose={() => select(null)} />
            ) : (
              <div className="pt-6">
                <p className="font-display text-[24px] font-semibold tracking-[-0.02em] text-ink">No peer selected</p>
                <p className="mt-2 text-[15px] leading-relaxed text-muted">
                  Select a node on the schematic or a row in the register to inspect its identity, eligibility, latency and events.
                </p>
              </div>
            )}
          </PaperSheet>
        </aside>
      </div>

    </div>
  )
}

function PeerDetails({ peer, onClose }: { peer: Peer; onClose: () => void }) {
  const history = peer.latencyHistory.map((v, i) => ({ t: `${(peer.latencyHistory.length - 1 - i) * 5} min ago`, ms: v }))
  const peerEvents = eventsForPeer(peer.id)
  const state = peerState(peer)
  const related = incidents.filter((i) => i.peerId === peer.id)
  return (
    <div className="fade-in">
      <div className="flex items-start justify-between gap-4 pt-5">
        <div className="min-w-0">
          <p className="eyebrow text-faint">{peer.zone}</p>
          <h3 className="mt-2 font-mono text-[34px] font-medium leading-none tracking-[-0.02em] text-ink">{peer.id}</h3>
          <p className="mt-1.5 text-[15px]">
            <StatusText tone={state.tone} colorText>
              {state.text}
            </StatusText>
          </p>
        </div>
        <IconButton label="Close peer details" onClick={onClose} className="-mr-1">
          <X className="h-4 w-4" />
        </IconButton>
      </div>

      {/* The one record that matters most in a demo: can this peer sign? */}
      <p
        className={`mt-5 rounded-2xl px-4 py-3 text-[15px] leading-relaxed ${
          peer.eligible ? 'bg-accent/[0.1]' : peer.identity === 'QUARANTINED' ? 'bg-crit/[0.1]' : 'bg-warn/[0.1]'
        }`}
      >
        <span className={`mr-2 font-semibold ${peer.eligible ? 'text-accent' : peer.identity === 'QUARANTINED' ? 'text-crit' : 'text-warn'}`}>
          {peer.eligible ? 'Eligible to sign' : 'Cannot sign'}
        </span>
        <span className="text-ink">{peer.eligibilityNote}</span>
      </p>

      <div className="mt-6">
        <DetailList
          labelWidth="8.5rem"
          items={[
            {
              label: 'Last challenge',
              value: (
                <span>
                  {titleCase(peer.challengeResult)} <span className="font-mono text-[13px] text-muted">{fmtTime(peer.lastChallengeAt)} UTC</span>
                </span>
              ),
            },
            {
              label: 'Current epoch',
              value: <VoteCell p={peer} />,
            },
            { label: 'Capsule witness', value: <StatusText tone={witnessTone[peer.witness]}>{titleCase(peer.witness)}</StatusText> },
            { label: 'Public key', value: <span title={peer.publicKey}>ed25519:{shortHash(peer.publicKey, 12, 6)}</span>, mono: true },
            { label: 'Node ID', value: <span title={peer.nodeId}>{shortHash(peer.nodeId, 14, 6)}</span>, mono: true },
            { label: 'Address', value: peer.address, mono: true },
            { label: 'Uptime', value: peer.uptime },
          ]}
        />
      </div>

      <div className="mt-8">
        <div className="flex items-baseline justify-between">
          <h4 className="eyebrow text-faint">Latency · last hour</h4>
          <span className="font-mono text-[13px] text-muted">{peer.latencyMs === null ? 'no response' : `${peer.latencyMs} ms`}</span>
        </div>
        <div className="mt-3 h-24">
          <ResponsiveContainer width="100%" height="100%">
            <LineChart data={history} margin={{ top: 6, right: 2, left: 0, bottom: 2 }}>
              <YAxis tick={{ fill: '#877f73', fontSize: 11 }} axisLine={false} tickLine={false} width={30} tickCount={3} />
              <Tooltip
                contentStyle={{ background: '#1e2b36', border: '1px solid #34495a', borderRadius: 4, fontSize: 12.5 }}
                labelFormatter={(_, payload) => (payload?.[0]?.payload as { t?: string } | undefined)?.t ?? ''}
                labelStyle={{ color: '#91a0aa' }}
                formatter={(v) => [v === null || v === undefined ? 'no response' : `${v} ms`, 'Latency']}
              />
              <Line
                type="monotone"
                dataKey="ms"
                stroke={peer.connection === 'DEGRADED' ? '#d8a344' : '#3db39f'}
                strokeWidth={1.5}
                dot={false}
                connectNulls={false}
                isAnimationActive={false}
              />
            </LineChart>
          </ResponsiveContainer>
        </div>
        {peer.latencyHistory.some((v) => v === null) && <p className="mt-1 text-[13px] text-warn">Gap: no responses since the partition.</p>}
      </div>

      <div className="mt-8">
        <h4 className="eyebrow text-faint">Recent events</h4>
        <EventLog events={peerEvents} empty="No recorded events for this peer." showActor={false} />
      </div>

      {related.length > 0 && (
        <div className="mt-6 flex flex-wrap gap-2.5">
          {related.map((inc) => (
            <ButtonLink key={inc.id} to={`/incidents?id=${inc.id}`} size="sm" arrow>
              Open {inc.id}
            </ButtonLink>
          ))}
        </div>
      )}
    </div>
  )
}
