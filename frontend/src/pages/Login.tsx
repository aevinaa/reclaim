import { useState } from 'react'
import type { FormEvent } from 'react'
import { NavLink } from 'react-router-dom'
import { useSession } from '../api/Session'
import { errorSummary } from '../api/client'
import { Logo, NAV } from '../components/Shell'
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
    <div className="rc-login-page">
      <header className="rc-header rc-login-header">
        <NavLink to="/" aria-label="RECLAIM home"><Logo /></NavLink>
        <nav className="rc-nav" aria-label="Main">
          {NAV.map((n) => (
            <NavLink key={n.to} to={n.to} end={n.to === '/'} className="rc-nav-item">
              <span>{n.label}</span><small aria-hidden="true">{n.sub}</small>
            </NavLink>
          ))}
        </nav>
        <NavLink to="/login" className="rc-login" aria-current="page">Login<span aria-hidden="true">Login</span></NavLink>
      </header>

      <main className="rc-main rc-login-main">
        <header className="rc-login-intro">
          <h1 className="display">Operator Access</h1>
          <p>Authenticate to access the identity recovery console.</p>
        </header>

        <section className="rc-login-panel glass-panel" aria-labelledby="login-title">
          <div className="rc-login-panel-copy">
            <span className="rc-section-kicker">RECLAIM // SECURE CONSOLE</span>
            <h2 id="login-title">Operator sign-in</h2>
            <p>Your login verifies your identity. Security decisions require a separate cryptographic signature from reclaim sign.</p>
            <div className="rc-login-decoration" aria-hidden="true">
              <span>IDENTITY</span><span>VERIFICATION</span><span>TRUST RECOVERY</span>
            </div>
          </div>
          <form onSubmit={(e) => void submit(e)} className="rc-login-form">
            {expired && (
              <p role="status" className="rc-login-message rc-login-warning">
                Your session expired. All data was cleared from this page.
              </p>
            )}
            <label>
              <span>Operator ID</span>
              <input value={user} onChange={(e) => setUser(e.target.value)} autoComplete="username" required />
            </label>
            <label>
              <span>Password</span>
              <input type="password" value={pw} onChange={(e) => setPw(e.target.value)} autoComplete="current-password" required />
            </label>
            {error && <p role="alert" className="rc-login-message rc-login-error">{error}</p>}
            <Button type="submit" variant="primary" busy={busy} className="rc-login-submit w-full justify-center">
              Sign in
            </Button>
            <p className="rc-login-footnote">ACCESS IS RECORDED · SECURITY ACTIONS REQUIRE OPERATOR SIGNATURE</p>
          </form>
        </section>
      </main>
    </div>
  )
}
