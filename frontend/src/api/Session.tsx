/*
 * Operator session (§22.1 F-4, F-7). Permissions from /auth/session are used only
 * to show or enable controls; every service re-checks them. On expiry or logout
 * all data held in memory is dropped and the login page is shown. Nothing is
 * stored in localStorage.
 */
import { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react'
import type { ReactNode } from 'react'
import { ApiError, setCsrf, setUnauthorizedHandler } from './client'
import { api } from './gateway'
import type { Session } from './types'

interface SessionCtx {
  session: Session | null
  checking: boolean
  expired: boolean
  login: (u: string, p: string) => Promise<void>
  logout: () => Promise<void>
  can: (perm: string) => boolean
}

const Ctx = createContext<SessionCtx | null>(null)

export function SessionProvider({ children }: { children: ReactNode }) {
  const [session, setSession] = useState<Session | null>(null)
  const [checking, setChecking] = useState(true)
  const [expired, setExpired] = useState(false)

  const drop = useCallback((wasExpired: boolean) => {
    setCsrf('')
    setSession(null)
    setExpired(wasExpired)
  }, [])

  useEffect(() => {
    setUnauthorizedHandler(() => drop(true))
    api
      .session()
      .then((s) => {
        setCsrf(s.csrf_token)
        setSession(s)
      })
      .catch((e) => {
        if (!(e instanceof ApiError && e.status === 401)) console.warn(e)
      })
      .finally(() => setChecking(false))
    return () => setUnauthorizedHandler(null)
  }, [drop])

  const login = useCallback(async (u: string, p: string) => {
    const s = await api.login(u, p)
    setCsrf(s.csrf_token)
    setExpired(false)
    setSession(s)
  }, [])

  const logout = useCallback(async () => {
    try {
      await api.logout()
    } finally {
      drop(false)
    }
  }, [drop])

  const value = useMemo<SessionCtx>(
    () => ({ session, checking, expired, login, logout, can: (p: string) => !!session?.permissions.includes(p) }),
    [session, checking, expired, login, logout],
  )
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>
}

export function useSession(): SessionCtx {
  const c = useContext(Ctx)
  if (!c) throw new Error('useSession outside SessionProvider')
  return c
}
