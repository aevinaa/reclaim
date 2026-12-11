import { useState } from 'react'
import type { FormEvent } from 'react'
import { useSession } from '../api/Session'
import { errorSummary } from '../api/client'
import { Logo } from '../components/Shell'
import { Button } from '../components/ui'

export function Login() {
  const { login, expired } = useSession()
  const [user, setUser] = useState('')
  const [pw, setPw] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const submit = async (e: FormEvent) => {
    e.preventDefault()
    setBusy(true)
    setError(null)
    try {
      await login(user.trim(), pw)
      setPw('')
    } catch (err) {
      setError(errorSummary(err))
    } finally {
      setBusy(false)
    }
  }
  return (
    <div className="flex min-h-screen items-center justify-center px-5">
      <form onSubmit={(e) => void submit(e)} className="glass-panel w-full max-w-[400px] space-y-5 p-8" aria-labelledby="login-title">
        <Logo />
        <div>
          <h1 id="login-title" className="text-[22px] font-semibold text-ink">
            Operator sign-in
          </h1>
          <p className="mt-1 text-[14px] text-muted">Your login proves who is using the console. Security decisions also need your signature from reclaim sign.</p>
        </div>
        {expired && (
          <p role="status" className="rounded-lg bg-warn/[0.1] px-3 py-2 text-[13.5px] text-warn ring-1 ring-inset ring-warn/20">
            Your session expired. All data was cleared from this page.
          </p>
        )}
        <label className="block text-[13.5px] text-muted">
          Operator ID
          <input value={user} onChange={(e) => setUser(e.target.value)} autoComplete="username" required className="mt-1 w-full rounded-lg border border-line bg-black/30 px-3 py-2 text-ink" />
        </label>
        <label className="block text-[13.5px] text-muted">
          Password
          <input type="password" value={pw} onChange={(e) => setPw(e.target.value)} autoComplete="current-password" required className="mt-1 w-full rounded-lg border border-line bg-black/30 px-3 py-2 text-ink" />
        </label>
        {error && (
          <p role="alert" className="text-[13.5px] text-[#ffb3b8]">
            {error}
          </p>
        )}
        <Button type="submit" variant="primary" busy={busy} className="w-full justify-center">
          Sign in
        </Button>
      </form>
    </div>
  )
}
