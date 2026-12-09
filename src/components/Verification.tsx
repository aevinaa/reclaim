import type { ReactNode } from 'react'
import { Stamp } from './StatusBadge'
import { fmtTime } from '../lib/format'
import { shortHash } from '../lib/mockHash'
import type { AuditEntry, Tone, TrustCapsule } from '../types'

/* ── Check sheet ─────────────────────────────────────────────────────────── */

export type CheckResult = 'PASS' | 'ATTENTION' | 'FAIL'

export interface Check {
  id: string
  statement: string
  evidence: ReactNode
  result: CheckResult
}

const resultTone: Record<CheckResult, Tone> = { PASS: 'ok', ATTENTION: 'warn', FAIL: 'crit' }

/** Numbered verification checks with evidence and a stamped verdict. */
export function CheckSheet({ checks }: { checks: Check[] }) {
  return (
    <ol className="border-y border-line-strong">
      {checks.map((c) => (
        <li
          key={c.id}
          className="grid grid-cols-[3rem_minmax(0,1fr)_auto] items-baseline gap-x-4 gap-y-1.5 border-b border-line py-4 last:border-0 md:grid-cols-[3.5rem_minmax(0,1fr)_minmax(0,1.15fr)_7rem]"
        >
          <span className="font-mono text-[12px] text-faint">{c.id}</span>
          <span className="text-[15.5px] leading-snug text-ink">{c.statement}</span>
          <span className="col-start-2 row-start-2 font-mono text-[12.5px] leading-relaxed text-muted md:col-start-3 md:row-start-1">{c.evidence}</span>
          <span className="col-start-3 row-start-1 text-right md:col-start-4">
            <Stamp tone={resultTone[c.result]}>{c.result}</Stamp>
          </span>
        </li>
      ))}
    </ol>
  )
}

/* ── Capsule witness fan ─────────────────────────────────────────────────── */

/**
 * The Trust Capsule on the left, its five witness signatures fanning out to
 * the right. Valid signatures are solid; an invalidated one is cut.
 */
export function WitnessFan({ capsule, required }: { capsule: TrustCapsule; required: number }) {
  const W = 700
  const H = 300
  const cx = 214
  const cy = H / 2
  const rows = capsule.witnesses.map((w, i) => ({ ...w, y: 42 + i * 54 }))
  const valid = capsule.witnesses.filter((w) => w.state === 'VALID').length
  return (
    <svg viewBox={`0 0 ${W} ${H}`} className="block h-auto w-full" role="img" aria-label={`Trust Capsule ${capsule.id}: ${valid} of ${capsule.witnesses.length} witness signatures valid; ${required} required.`}>
      {/* capsule block */}
      <g>
        <rect x={20} y={cy - 64} width={cx - 20} height={128} fill="#131d25" stroke="#2e3f4b" />
        <text x={36} y={cy - 38} fill="#636f75" fontSize="10.5" fontFamily="var(--font-mono)" letterSpacing="1.4">
          TRUST CAPSULE
        </text>
        <text x={36} y={cy - 14} fill="#ebe6dc" fontSize="16" fontFamily="var(--font-mono)" fontWeight={500}>
          {capsule.id}
        </text>
        <text x={36} y={cy + 10} fill="#9ba3a5" fontSize="11.5" fontFamily="var(--font-mono)">
          {shortHash(capsule.hash, 10, 6)}
        </text>
        <text x={36} y={cy + 30} fill="#9ba3a5" fontSize="11.5" fontFamily="var(--font-mono)">
          {capsule.workload}
        </text>
        <text x={36} y={cy + 50} fill={valid >= required ? '#3db39f' : '#d9604e'} fontSize="10.5" fontFamily="var(--font-mono)" letterSpacing="1.4">
          {valid}/{capsule.witnesses.length} VALID · MIN {required}
        </text>
      </g>
      {/* signature lines */}
      {rows.map((w) => {
        const ok = w.state === 'VALID'
        const x2 = 400
        const d = `M ${cx} ${cy} C ${cx + 90} ${cy}, ${x2 - 90} ${w.y}, ${x2} ${w.y}`
        const mx = (cx + x2) / 2
        const my = (cy + w.y) / 2
        return (
          <g key={w.peerId}>
            <path d={d} fill="none" stroke={ok ? '#3db39f' : '#d9604e'} strokeOpacity={ok ? 0.75 : 0.8} strokeWidth={ok ? 1.25 : 1} strokeDasharray={ok ? undefined : '3 4'} />
            {!ok && (
              <g transform={`translate(${mx} ${my})`}>
                <rect x={-7} y={-7} width={14} height={14} fill="#0d141a" />
                <path d="M-4 -4 L4 4 M4 -4 L-4 4" stroke="#d9604e" strokeWidth={1.5} />
              </g>
            )}
            <rect x={x2 - 3} y={w.y - 3} width={6} height={6} fill={ok ? '#3db39f' : '#0d141a'} stroke={ok ? 'none' : '#d9604e'} />
            <text x={x2 + 14} y={w.y - 3} fill="#ebe6dc" fontSize="13.5" fontFamily="var(--font-mono)">
              {w.peerId}
              <tspan dx="10" fill={ok ? '#9ba3a5' : '#d9604e'} fontSize="10.5" letterSpacing="1.2">
                {w.state}
              </tspan>
            </text>
            <text x={x2 + 14} y={w.y + 14} fill="#636f75" fontSize="11" fontFamily="var(--font-mono)">
              signed {fmtTime(w.signedAt)}Z{ok ? '' : ' · signer quarantined'}
            </text>
          </g>
        )
      })}
    </svg>
  )
}

/* ── Audit hash chain ────────────────────────────────────────────────────── */

/**
 * The newest audit entries as linked blocks. Each connector states whether
 * the next entry's "previous hash" equals this entry's hash.
 */
export function HashChain({ entries }: { entries: AuditEntry[] }) {
  const chain = [...entries].sort((a, b) => a.seq - b.seq)
  return (
    <div className="-mx-1 overflow-x-auto px-1 pb-2">
      <ol className="flex min-w-max items-stretch">
        {chain.map((e, i) => {
          const next = chain[i + 1]
          const linked = next ? next.prevHash === e.hash && next.linkVerified : true
          const head = i === chain.length - 1
          return (
            <li key={e.seq} className="flex items-stretch">
              <div className={`relative w-[10.5rem] border px-3 py-3 ${head ? 'border-accent/50' : 'border-line-strong'} bg-canvas`}>
                <p className="kicker flex justify-between text-faint">
                  <span className={head ? 'text-accent' : ''}>#{e.seq}</span>
                  <span>{fmtTime(e.at)}</span>
                </p>
                <p className="mt-2 truncate font-mono text-[12.5px] text-ink">{e.type}</p>
                <p className="mt-2 font-mono text-[11.5px] text-muted">
                  <span className="text-faint">hash </span>
                  {shortHash(e.hash, 6, 4)}
                </p>
                <p className="font-mono text-[11.5px] text-faint">prev {shortHash(e.prevHash, 6, 4)}</p>
                {head && <p className="kicker mt-2 text-accent">Head</p>}
              </div>
              {next && (
                <div className="flex w-10 flex-col items-center justify-center" aria-label={linked ? 'link verified' : 'link broken'}>
                  <span className={`font-mono text-[10.5px] ${linked ? 'text-accent' : 'text-crit'}`}>{linked ? '= ok' : '≠'}</span>
                  <span className={`mt-1 h-px w-full ${linked ? 'bg-accent/60' : 'bg-crit'}`} />
                </div>
              )}
            </li>
          )
        })}
      </ol>
    </div>
  )
}
