import { useState } from 'react'
import { api } from '../api/gateway'
import { useResource } from '../api/Live'
import { useOperation } from '../api/useOperation'
import { useSession } from '../api/Session'
import type { AuditResult } from '../api/types'
import { AsOf, ResourceState, Simulated } from '../components/Live'
import { Badge, Button, Dot, Empty, Outcome, PageHeader, Panel, statusTone } from '../components/ui'
import { eventSummary, eventTone } from '../lib/events'
import { fmtDateTime, fmtTime, humanize, short } from '../lib/format'

function Capsules() {
  const r = useResource(api.capsule)
  return (
    <Panel title="Trust capsule" description="EA-provenanced workload digests, witnessed by at least 3 peers. Digests are reported by the workload: this is not hardware attestation." actions={r.data && <AsOf serverTime={r.data.server_time} fetchedAt={r.fetchedAt} />}>
      <ResourceState r={r} what="capsules">
        {(v) =>
          !v.capsules?.length ? (
            <Empty>No capsule yet. The EA holder creates one with reclaim ea capsule create.</Empty>
          ) : (
            <div className="space-y-3">
              {v.capsules.map(({ capsule: c, trusted, witnessed_by, invalid_reason }) => (
                <div key={c.capsule_hash} className="rounded-lg p-3 text-[13px] ring-1 ring-inset ring-line">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono text-ink">{short(c.capsule_hash, 12, 6)}</span>
                    <Badge tone={trusted ? 'ok' : 'warn'}>{trusted ? 'TRUSTED' : invalid_reason ? invalid_reason.toUpperCase() : 'NOT YET TRUSTED'}</Badge>
                    <span className="text-faint">v{c.version} · {c.workload}</span>
                  </div>
                  <p className="mt-1 text-muted">
                    image {short(c.image_digest, 14, 6)} · config {short(c.config_hash, 14, 6)} · actions {c.allowed_actions.join(', ')} · valid until {fmtDateTime(c.valid_until)}
                  </p>
                  <p className="text-faint">witnessed by {witnessed_by?.length ? witnessed_by.join(', ') : 'no peer yet'}</p>
                </div>
              ))}
              <p className="text-[12.5px] text-faint">Policy bundle {short(v.policy_bundle_hash, 12, 6)} (hash pinned in the EA trust config)</p>
            </div>
          )
        }
      </ResourceState>
    </Panel>
  )
}

function Verify() {
  const { can } = useSession()
  const op = useOperation()
  const [res, setRes] = useState<AuditResult | null>(null)
  const cps = useResource(api.checkpoints)
  const download = async () => {
    const data = await api.exportAudit()
    const url = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' }))
    const a = document.createElement('a')
    a.href = url
    a.download = `reclaim-audit-${new Date().toISOString().replace(/[:.]/g, '-')}.json`
    a.click()
    URL.revokeObjectURL(url)
    return 'export downloaded — verify it offline with: reclaim audit verify <file>'
  }
  return (
    <Panel title="Audit verification" description="VALID only when the chain reaches a checkpoint countersigned by 3 peers. Events after the last anchor are UNVERIFIED, never assumed valid.">
      <div className="flex flex-wrap gap-2">
        <Button variant="primary" disabled={!can('audit:verify')} busy={op.pending === 'verify'} onClick={() => void op.run('verify', 'Audit verification', api.verifyAudit, (r) => { setRes(r); return r.status })}>
          Verify chain against peer anchors
        </Button>
        <Button disabled={!can('audit:read')} busy={op.pending === 'export'} onClick={() => void op.run('export', 'Audit export', download, (m) => m)}>
          Download export
        </Button>
      </div>
      <div className="mt-3">
        <Outcome outcome={op.outcome} onDismiss={op.clear} />
      </div>
      {res && (
        <div className="mt-3 text-[13.5px]">
          <Badge tone={statusTone(res.status)}>{res.status}</Badge>
          <span className="ml-2 text-muted">
            {res.events} events · anchored to #{res.anchored_seq} by {res.anchored_by?.join(', ') || 'no peers'}
            {res.unanchored_tail > 0 ? ` · ${res.unanchored_tail} event(s) after the anchor` : ''}
          </span>
          {res.reasons?.map((r) => (
            <p key={r} className="mt-1 text-[#ffb3b8]">
              {r}
            </p>
          ))}
        </div>
      )}
      <div className="mt-4">
        <ResourceState r={cps} what="checkpoints">
          {(v) =>
            !v.checkpoints?.length ? (
              <Empty>No checkpoint yet (every 25 events or 10 s).</Empty>
            ) : (
              <ul className="space-y-1 text-[13px]">
                {v.checkpoints.slice(0, 8).map((c) => (
                  <li key={c.checkpoint.seq} className="flex flex-wrap gap-2">
                    <span className="font-mono text-ink">#{c.checkpoint.seq}</span>
                    <span className="font-mono text-faint">{short(c.checkpoint.head_hash, 10, 4)}</span>
                    <Badge tone={(c.anchored_by?.length ?? 0) >= 3 ? 'ok' : 'warn'}>{(c.anchored_by?.length ?? 0) >= 3 ? 'ANCHORED' : 'NOT ANCHORED'}</Badge>
                    <span className="text-faint">{c.anchored_by?.join(', ') || 'no countersignatures'}</span>
                  </li>
                ))}
              </ul>
            )
          }
        </ResourceState>
      </div>
    </Panel>
  )
}

function Log() {
  const [offset, setOffset] = useState(0)
  const r = useResource(() => api.audit(offset, 25), [offset])
  return (
    <Panel title="Audit log" description="Newest first. Each event is canonical, hash-chained and signed in its own domain." actions={r.data && <AsOf serverTime={r.data.server_time} fetchedAt={r.fetchedAt} />}>
      <ResourceState r={r} what="audit events">
        {(v) => (
          <>
            {v.events.length === 0 ? (
              <Empty>No events.</Empty>
            ) : (
              <ul className="divide-y divide-line">
                {v.events.map((e) => (
                  <li key={e.seq} className="flex items-start gap-3 py-2 text-[13.5px]">
                    <Dot tone={eventTone(e.type)} />
                    <span className="min-w-0 flex-1">
                      <span className="text-ink">{humanize(e.type)}</span> {e.simulated && <Simulated />}
                      <span className="block break-words text-faint">
                        #{e.seq} · {e.actor} · {fmtTime(e.time)} · {eventSummary(e.type, e.payload)}
                      </span>
                    </span>
                    <span className="hidden font-mono text-[12px] text-faint md:block">{short(e.hash, 8, 4)}</span>
                  </li>
                ))}
              </ul>
            )}
            <div className="mt-3 flex items-center gap-2 text-[13px] text-muted">
              <Button size="sm" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - 25))}>
                Newer
              </Button>
              <Button size="sm" disabled={offset + 25 >= v.total} onClick={() => setOffset(offset + 25)}>
                Older
              </Button>
              <span>
                {v.total === 0 ? 0 : offset + 1}–{Math.min(offset + 25, v.total)} of {v.total}
              </span>
            </div>
          </>
        )}
      </ResourceState>
    </Panel>
  )
}

export function Security() {
  return (
    <div className="space-y-8">
      <PageHeader eyebrow="Security" title="Capsule, policy and audit integrity" description="What the system can prove, and how to check it yourself." />
      <div className="grid gap-6 lg:grid-cols-2">
        <Capsules />
        <Verify />
      </div>
      <Log />
    </div>
  )
}
