import React, { useEffect, useState } from 'react'
import { useNavigate, useSearchParams } from 'react-router-dom'
import { KeyRound, Lock, LogIn, Shield, ShieldCheck, User } from 'lucide-react'
import { api } from '../api'
import { LanguageSwitcher } from '../components/LanguageSwitcher'
import { useAuth } from '../context/AuthContext'
import { useI18n } from '../i18n/I18nContext'
import type { AuthProvidersResponse } from '../types'

export function LoginPage() {
  const { login, verifyMFA, exchangeSSO } = useAuth()
  const { t } = useI18n()
  const navigate = useNavigate()
  const [searchParams, setSearchParams] = useSearchParams()

  const [username, setUsername] = useState('admin')
  const [password, setPassword] = useState('')
  const [error, setError] = useState('')
  const [submitting, setSubmitting] = useState(false)

  const [mfaToken, setMFAToken] = useState<string | null>(null)
  const [mfaUser, setMFAUser] = useState('')
  const [otpCode, setOtpCode] = useState('')

  const [providers, setProviders] = useState<AuthProvidersResponse | null>(null)

  useEffect(() => {
    api.authProviders().then(setProviders).catch(() => {})
  }, [])

  // 处理 OIDC 回调携带的 60 秒一次性 sso_code 或 sso_error
  useEffect(() => {
    const ssoErr = searchParams.get('sso_error')
    if (ssoErr) {
      setError(ssoErr)
      setSearchParams({}, { replace: true })
      return
    }
    const ssoCode = searchParams.get('sso_code')
    if (ssoCode) {
      setSearchParams({}, { replace: true })
      setSubmitting(true)
      exchangeSSO(ssoCode)
        .then((res) => {
          if (res.mfaRequired && res.mfaToken) {
            setMFAToken(res.mfaToken)
            setMFAUser(res.username || '')
          } else {
            navigate('/', { replace: true })
          }
        })
        .catch((err) => {
          setError(err instanceof Error ? err.message : 'OIDC 登录失败')
        })
        .finally(() => setSubmitting(false))
    }
  }, [searchParams, setSearchParams, exchangeSSO, navigate])

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    setError('')
    setSubmitting(true)
    try {
      if (mfaToken) {
        await verifyMFA(mfaToken, otpCode.trim())
        navigate('/', { replace: true })
      } else {
        const res = await login(username, password)
        if (res.mfaRequired && res.mfaToken) {
          setMFAToken(res.mfaToken)
          setMFAUser(res.username || username)
          setOtpCode('')
        } else {
          navigate('/', { replace: true })
        }
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : '登录失败')
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <div className="min-h-screen bg-slate-950 flex items-center justify-center p-4 relative overflow-hidden">
      <div className="absolute inset-0 bg-[radial-gradient(circle_at_top_right,rgba(79,70,229,0.22),transparent_45%),radial-gradient(circle_at_bottom_left,rgba(16,185,129,0.12),transparent_45%)]" />
      <div className="absolute top-4 right-4 z-20">
        <LanguageSwitcher variant="dark" />
      </div>
      <div className="relative w-full max-w-md bg-slate-900/90 backdrop-blur border border-slate-800 rounded-2xl shadow-2xl p-8">
        <div className="flex flex-col items-center text-center mb-7">
          <div className="h-14 w-14 rounded-2xl bg-indigo-600 flex items-center justify-center shadow-lg shadow-indigo-900/50 mb-4">
            {mfaToken ? <ShieldCheck className="h-7 w-7 text-white" /> : <Shield className="h-7 w-7 text-white" />}
          </div>
          <h1 className="text-xl font-bold text-white tracking-tight">{t('login.title')}</h1>
          <p className="text-xs text-slate-400 mt-1.5">
            {mfaToken ? t('login.mfaSubtitle', { user: mfaUser }) : t('login.subtitle')}
          </p>
        </div>

        <form onSubmit={handleSubmit} className="space-y-4">
          {error && (
            <div className="p-3 rounded-lg bg-rose-500/15 border border-rose-500/40 text-xs text-rose-200">
              {error}
            </div>
          )}

          {mfaToken ? (
            <>
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">
                  {t('login.mfaLabel')}
                </label>
                <div className="relative">
                  <KeyRound className="h-4 w-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
                  <input
                    type="text"
                    required
                    autoFocus
                    value={otpCode}
                    onChange={(e) => setOtpCode(e.target.value)}
                    placeholder={t('login.mfaPlaceholder')}
                    className="w-full pl-9 pr-3 py-2.5 rounded-lg bg-slate-950 border border-slate-700 text-sm font-mono tracking-widest text-white placeholder:text-slate-500 focus:outline-none focus:ring-2 focus:ring-indigo-500"
                  />
                </div>
              </div>

              <button
                type="submit"
                disabled={submitting}
                className="w-full py-2.5 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white text-sm font-semibold shadow-lg shadow-indigo-900/40 transition-colors disabled:opacity-50"
              >
                {submitting ? t('login.mfaVerifying') : t('login.mfaSubmit')}
              </button>

              <button
                type="button"
                onClick={() => {
                  setMFAToken(null)
                  setOtpCode('')
                  setError('')
                }}
                className="w-full py-2 rounded-lg text-xs text-slate-400 hover:text-slate-200"
              >
                {t('login.backToLogin')}
              </button>
            </>
          ) : (
            <>
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">
                  {t('login.username')}
                </label>
                <div className="relative">
                  <User className="h-4 w-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
                  <input
                    type="text"
                    required
                    autoFocus
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                    placeholder={t('login.usernamePlaceholder')}
                    className="w-full pl-9 pr-3 py-2.5 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white placeholder:text-slate-500 focus:outline-none focus:ring-2 focus:ring-indigo-500"
                  />
                </div>
                {providers?.ldap_enabled && (
                  <p className="text-[11px] text-slate-400 mt-1">{t('login.ldapHint')}</p>
                )}
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">{t('login.password')}</label>
                <div className="relative">
                  <Lock className="h-4 w-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
                  <input
                    type="password"
                    required
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder={t('login.passwordPlaceholder')}
                    className="w-full pl-9 pr-3 py-2.5 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white placeholder:text-slate-500 focus:outline-none focus:ring-2 focus:ring-indigo-500"
                  />
                </div>
              </div>

              <button
                type="submit"
                disabled={submitting}
                className="w-full py-2.5 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white text-sm font-semibold shadow-lg shadow-indigo-900/40 transition-colors disabled:opacity-50"
              >
                {submitting ? t('login.signingIn') : t('login.signIn')}
              </button>

              {providers?.oidc_enabled && (
                <a
                  href="/api/v1/auth/oidc/login"
                  className="w-full inline-flex items-center justify-center gap-2 py-2.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-100 text-xs font-semibold transition-colors"
                >
                  <LogIn className="h-4 w-4 text-emerald-400" />
                  {providers.oidc_name || t('login.ssoButton')}
                </a>
              )}
            </>
          )}
        </form>

        <div className="mt-6 pt-5 border-t border-slate-800 text-[11px] text-slate-400 space-y-1">
          <div className="font-medium text-slate-300">{t('login.defaultAccounts')}</div>
          <div>
            <span className="font-mono text-amber-300">admin</span> /{' '}
            <span className="font-mono text-slate-300">Admin@123456</span>
            {' · '}
            <span className="font-mono text-emerald-300">viewer</span> /{' '}
            <span className="font-mono text-slate-300">Viewer@123456</span>
          </div>
        </div>
      </div>
    </div>
  )
}
