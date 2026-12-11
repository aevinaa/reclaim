/*
 * Operator signing (§6.5, §22.1 F-5). The console never holds a key and cannot
 * sign: it prepares a canonical request, the operator signs it in `reclaim sign`
 * on their own machine, and pastes back only the signature. What gets signed is
 * what `reclaim sign` decodes and shows — not what this page shows.
 */
import { useState } from 'react'
import { ClipboardCopy, KeyRound, ShieldAlert } from 'lucide-react'
import { api } from '../api/gateway'
import { errorSummary } from '../api/client'
import { useLive } from '../api/Live'
import type { Prepared } from '../api/types'
import { fmtDateTime } from '../lib/format'
import { Badge, Button } from './ui'

function flatten(v: unknown, prefix = ''): [string, string][] {
  if (v === null || v === undefined) return []
  if (Array.isArray(v)) return [[prefix, v.map((x) => (typeof x === 'object' ? JSON.stringify(x) : String(x))).join(', ') || '—']]
  if (typeof v === 'object') return Object.entries(v as Record<string, unknown>).flatMap(([k, x]) => flatten(x, prefix ? `${prefix}.${k}` : k))
  return [[prefix, String(v)]]
}

export function SigningFlow({
  action,
  params,
  submitPath,
  label,
  danger = false,
  disabled = false,
  disabledReason,
  onDone,
}: {
  action: string
  params: Record<string, unknown>
  submitPath: string
  label: string
  danger?: boolean
  disabled?: boolean
  disabledReason?: string
  onDone?: (result: unknown) => void
}) {
  const { refresh } = useLive()
  const [prep, setPrep] = useState<Prepared | null>(null)
  const [sig, setSig] = useState('')
  const [busy, setBusy] = useState<'prepare' | 'submit' | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [result, setResult] = useState<string | null>(null)
  const [copied, setCopied] = useState(false)

  const prepare = async () => {
    setBusy('prepare')
    setError(null)
    setResult(null)
    try {
      setPrep(await api.prepare(action, params))
      setSig('')
    } catch (e) {
      setError(errorSummary(e))
    } finally {
      setBusy(null)
    }
  }
  const submit = async () => {
    if (!prep) return
    setBusy('submit')
    setError(null)
    try {
      const r = await api.submit<unknown>(submitPath, prep.request.payload_hash, sig.trim())
      setResult('The backend verified your signature against your key in the EA directory and accepted the action.')
      setPrep(null)
      setSig('')
      onDone?.(r)
    } catch (e) {
      setError(errorSummary(e))
    } finally {
      setBusy(null)
      refresh()
    }
  }

  if (disabled)
    return (
      <p className="text-[13.5px] text-faint" title={disabledReason}>
        {label}: {disabledReason ?? 'not permitted for your roles'}
      </p>
    )

  return (
    <div className="space-y-3">
      {!prep && (
        <Button variant={danger ? 'danger' : 'primary'} busy={busy === 'prepare'} onClick={() => void prepare()} icon={<KeyRound className="h-4 w-4" />}>
          {label}
        </Button>
      )}
      {prep && (
        <div className="space-y-3 rounded-xl border border-line-strong bg-white/[0.02] p-4">
          <div className="flex flex-wrap items-center gap-2">
            <Badge tone={danger ? 'crimson' : 'violet'}>{prep.action.toUpperCase()}</Badge>
            <span className="text-[13.5px] text-muted">
              short code <span className="font-mono text-ink">{prep.request.short_code}</span> · request expires {fmtDateTime(prep.expires_at)}
            </span>
          </div>
          <dl className="grid grid-cols-[minmax(0,180px)_1fr] gap-x-4 gap-y-1 text-[13px]">
            {flatten(prep.fields).map(([k, v]) => (
              <div key={k} className="contents">
                <dt className="truncate text-faint">{k}</dt>
                <dd className="break-all font-mono text-ink">{v}</dd>
              </div>
            ))}
          </dl>
          <p className="flex items-start gap-2 rounded-lg bg-warn/[0.08] px-3 py-2 text-[13px] text-warn ring-1 ring-inset ring-warn/20">
            <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" aria-hidden />
            Sign in <span className="font-mono">reclaim sign sign --public &lt;your copy of deploy/public&gt;</span>. Check the values the signer shows, not this page, and confirm the short code with the other operator.
          </p>
          <div>
            <div className="mb-1 flex items-center justify-between text-[12.5px] text-faint">
              <span>Signing request (copy into reclaim sign)</span>
              <button
                type="button"
                className="inline-flex items-center gap-1 text-muted hover:text-ink"
                onClick={() => {
                  void navigator.clipboard?.writeText(prep.block).then(() => setCopied(true))
                }}
              >
                <ClipboardCopy className="h-3.5 w-3.5" /> {copied ? 'Copied' : 'Copy'}
              </button>
            </div>
            <textarea readOnly value={prep.block} rows={3} className="w-full resize-none rounded-lg border border-line bg-black/30 p-2 font-mono text-[11.5px] text-muted" onFocus={(e) => e.currentTarget.select()} />
          </div>
          <label className="block text-[12.5px] text-faint">
            Signature from reclaim sign (RECLAIM-SIGNATURE-v2:…)
            <textarea value={sig} onChange={(e) => setSig(e.target.value)} rows={2} className="mt-1 w-full rounded-lg border border-line bg-black/30 p-2 font-mono text-[12px] text-ink" placeholder="RECLAIM-SIGNATURE-v2:…" />
          </label>
          <div className="flex gap-2">
            <Button variant={danger ? 'danger' : 'primary'} busy={busy === 'submit'} disabled={!sig.trim().startsWith('RECLAIM-SIGNATURE-v2:')} onClick={() => void submit()}>
              Submit signature
            </Button>
            <Button variant="ghost" onClick={() => setPrep(null)}>
              Cancel
            </Button>
          </div>
        </div>
      )}
      {error && (
        <p role="alert" className="rounded-xl bg-crimson/[0.08] px-4 py-2.5 text-[13.5px] text-[#ffd9db] ring-1 ring-inset ring-crimson/25">
          Refused by the backend: {error}
        </p>
      )}
      {result && (
        <p role="status" className="rounded-xl bg-ok/[0.07] px-4 py-2.5 text-[13.5px] text-ok ring-1 ring-inset ring-ok/20">
          {result}
        </p>
      )}
    </div>
  )
}
