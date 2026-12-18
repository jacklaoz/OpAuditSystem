import React, { useEffect, useState } from 'react'
import { useNavigate, useSearchParams } from 'react-router-dom'
import { KeyRound, Lock, LogIn, Shield, ShieldCheck, User } from 'lucide-react'
import { api } from '../api'
import { useAuth } from '../context/AuthContext'
import type { AuthProvidersResponse } from '../types'

export function LoginPage() {
  const { login, verifyMFA, exchangeSSO } = useAuth()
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
      <div className="relative w-full max-w-md bg-slate-900/90 backdrop-blur border border-slate-800 rounded-2xl shadow-2xl p-8">
        <div className="flex flex-col items-center text-center mb-7">
          <div className="h-14 w-14 rounded-2xl bg-indigo-600 flex items-center justify-center shadow-lg shadow-indigo-900/50 mb-4">
            {mfaToken ? <ShieldCheck className="h-7 w-7 text-white" /> : <Shield className="h-7 w-7 text-white" />}
          </div>
          <h1 className="text-xl font-bold text-white tracking-tight">OpAudit 运维审计系统</h1>
          <p className="text-xs text-slate-400 mt-1.5">
            {mfaToken
              ? `账号 ${mfaUser} 已启用双因子认证，请输入动态验证码`
              : '内核级终端录像 · BPF LSM 高危阻断 · 零信任堡垒机'}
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
                  6 位 TOTP 动态验证码（或 10 位应急恢复码）
                </label>
                <div className="relative">
                  <KeyRound className="h-4 w-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
                  <input
                    type="text"
                    required
                    autoFocus
                    value={otpCode}
                    onChange={(e) => setOtpCode(e.target.value)}
                    placeholder="例如：123456 或 A1B2C-3D4E5"
                    className="w-full pl-9 pr-3 py-2.5 rounded-lg bg-slate-950 border border-slate-700 text-sm font-mono tracking-widest text-white placeholder:text-slate-500 focus:outline-none focus:ring-2 focus:ring-indigo-500"
                  />
                </div>
              </div>

              <button
                type="submit"
                disabled={submitting}
                className="w-full py-2.5 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white text-sm font-semibold shadow-lg shadow-indigo-900/40 transition-colors disabled:opacity-50"
              >
                {submitting ? '正在校验动态码...' : '验证并进入控制台'}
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
                返回账号密码登录
              </button>
            </>
          ) : (
            <>
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">
                  用户名{providers?.ldap_enabled ? '（支持本地或 LDAP / AD 域账号）' : ''}
                </label>
                <div className="relative">
                  <User className="h-4 w-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
                  <input
                    type="text"
                    required
                    autoFocus
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                    placeholder="admin 或 viewer"
                    className="w-full pl-9 pr-3 py-2.5 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white placeholder:text-slate-500 focus:outline-none focus:ring-2 focus:ring-indigo-500"
                  />
                </div>
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">密码</label>
                <div className="relative">
                  <Lock className="h-4 w-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
                  <input
                    type="password"
                    required
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder="请输入登录密码"
                    className="w-full pl-9 pr-3 py-2.5 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white placeholder:text-slate-500 focus:outline-none focus:ring-2 focus:ring-indigo-500"
                  />
                </div>
              </div>

              <button
                type="submit"
                disabled={submitting}
                className="w-full py-2.5 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white text-sm font-semibold shadow-lg shadow-indigo-900/40 transition-colors disabled:opacity-50"
              >
                {submitting ? '正在验证身份...' : '登录控制台'}
              </button>

              {providers?.oidc_enabled && (
                <a
                  href="/api/v1/auth/oidc/login"
                  className="w-full inline-flex items-center justify-center gap-2 py-2.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-100 text-xs font-semibold transition-colors"
                >
                  <LogIn className="h-4 w-4 text-emerald-400" />
                  使用 {providers.oidc_name || '企业 OIDC 单点登录'} 登录
                </a>
              )}
            </>
          )}
        </form>

        <div className="mt-6 pt-5 border-t border-slate-800 text-[11px] text-slate-400 space-y-1">
          <div className="font-medium text-slate-300">默认初始化分级账号（首次启动生成）：</div>
          <div>
            管理员：<span className="font-mono text-amber-300">admin</span> /{' '}
            <span className="font-mono text-slate-300">Admin@123456</span>（全量策略、用户与处置权限）
          </div>
          <div>
            查看员：<span className="font-mono text-emerald-300">viewer</span> /{' '}
            <span className="font-mono text-slate-300">Viewer@123456</span>（只读录像回放与授权主机登录）
          </div>
        </div>
      </div>
    </div>
  )
}
