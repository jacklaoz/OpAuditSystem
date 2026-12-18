import React, { createContext, useCallback, useContext, useEffect, useState } from 'react'
import { api, getStoredToken, setStoredToken } from '../api'
import type { EngineStatus, User } from '../types'

export interface LoginResult {
  mfaRequired?: boolean
  mfaToken?: string
  username?: string
}

interface AuthContextValue {
  user: User | null
  engine: EngineStatus | null
  loading: boolean
  isAdmin: boolean
  login: (username: string, password: string) => Promise<LoginResult>
  verifyMFA: (mfaToken: string, code: string) => Promise<void>
  exchangeSSO: (ssoCode: string) => Promise<LoginResult>
  logout: () => Promise<void>
  refreshMe: () => Promise<void>
}

const AuthContext = createContext<AuthContextValue | null>(null)

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [user, setUser] = useState<User | null>(null)
  const [engine, setEngine] = useState<EngineStatus | null>(null)
  const [loading, setLoading] = useState(true)

  const refreshMe = useCallback(async () => {
    const tok = getStoredToken()
    if (!tok) {
      setUser(null)
      setLoading(false)
      return
    }
    try {
      const res = await api.me()
      setUser(res.user)
      setEngine(res.engine)
    } catch {
      setStoredToken(null)
      setUser(null)
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    refreshMe()
    const onExpired = () => {
      setUser(null)
    }
    window.addEventListener('ebpf-auth-expired', onExpired)
    return () => window.removeEventListener('ebpf-auth-expired', onExpired)
  }, [refreshMe])

  const login = useCallback(async (username: string, password: string): Promise<LoginResult> => {
    const res = await api.login(username, password)
    if (res.mfa_required && res.mfa_token) {
      return { mfaRequired: true, mfaToken: res.mfa_token, username: res.username || username }
    }
    if (res.token && res.user) {
      setStoredToken(res.token)
      setUser(res.user)
      if (res.engine) setEngine(res.engine)
    }
    return {}
  }, [])

  const verifyMFA = useCallback(async (mfaToken: string, code: string) => {
    const res = await api.verifyMFALogin(mfaToken, code)
    setStoredToken(res.token)
    setUser(res.user)
    setEngine(res.engine)
  }, [])

  const exchangeSSO = useCallback(async (ssoCode: string): Promise<LoginResult> => {
    const res = await api.exchangeSSOCode(ssoCode)
    if (res.mfa_required && res.mfa_token) {
      return { mfaRequired: true, mfaToken: res.mfa_token, username: res.username }
    }
    if (res.token && res.user) {
      setStoredToken(res.token)
      setUser(res.user)
      if (res.engine) setEngine(res.engine)
    }
    return {}
  }, [])

  const logout = useCallback(async () => {
    try {
      await api.logout()
    } catch {
      // ignore
    }
    setStoredToken(null)
    setUser(null)
  }, [])

  return (
    <AuthContext.Provider
      value={{
        user,
        engine,
        loading,
        isAdmin: user?.role === 'admin',
        login,
        verifyMFA,
        exchangeSSO,
        logout,
        refreshMe,
      }}
    >
      {children}
    </AuthContext.Provider>
  )
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext)
  if (!ctx) throw new Error('useAuth must be used within AuthProvider')
  return ctx
}
