import React, { useCallback, useEffect, useState } from 'react'
import { CheckCircle2, KeyRound, Plus, ShieldCheck, Smartphone, Trash2, X } from 'lucide-react'
import { api } from '../api'
import { useAuth } from '../context/AuthContext'
import type { UserSSHKey } from '../types'
import { formatDateTime } from '../utils/format'

interface Props {
  onClose: () => void
}

export function ProfileSecurityModal({ onClose }: Props) {
  const { user, refreshMe } = useAuth()
  const [tab, setTab] = useState<'mfa' | 'keys'>('mfa')
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null)

  // MFA 状态
  const [setupData, setSetupData] = useState<{ secret: string; qr_data_url: string } | null>(null)
  const [otpCode, setOtpCode] = useState('')
  const [recoveryCodes, setRecoveryCodes] = useState<string[] | null>(null)
  const [disablePass, setDisablePass] = useState('')
  const [disableCode, setDisableCode] = useState('')
  const [busyMFA, setBusyMFA] = useState(false)

  // SSH 公钥状态
  const [keys, setKeys] = useState<UserSSHKey[]>([])
  const [keyName, setKeyName] = useState('')
  const [keyBody, setKeyBody] = useState('')
  const [savingKey, setSavingKey] = useState(false)

  const loadKeys = useCallback(async () => {
    try {
      const res = await api.listUserSSHKeys(false)
      setKeys(res.items || [])
    } catch {
      // ignore
    }
  }, [])

  useEffect(() => {
    loadKeys()
  }, [loadKeys])

  const handleStartMFASetup = async () => {
    setBusyMFA(true)
    setMsg(null)
    try {
      const res = await api.mfaSetup()
      setSetupData({ secret: res.secret, qr_data_url: res.qr_data_url })
      setRecoveryCodes(null)
      setOtpCode('')
    } catch (err) {
      setMsg({ ok: false, text: err instanceof Error ? err.message : '初始化 MFA 失败' })
    } finally {
      setBusyMFA(false)
    }
  }

  const handleEnableMFA = async (e: React.FormEvent) => {
    e.preventDefault()
    setBusyMFA(true)
    setMsg(null)
    try {
      const res = await api.mfaEnable(otpCode.trim())
      setRecoveryCodes(res.recovery_codes || [])
      setSetupData(null)
      setOtpCode('')
      await refreshMe()
      setMsg({ ok: true, text: '双因子认证已成功开启！请立即妥善保存下方 8 组一次性应急恢复码。' })
    } catch (err) {
      setMsg({ ok: false, text: err instanceof Error ? err.message : '验证码校验失败' })
    } finally {
      setBusyMFA(false)
    }
  }

  const handleDisableMFA = async (e: React.FormEvent) => {
    e.preventDefault()
    setBusyMFA(true)
    setMsg(null)
    try {
      await api.mfaDisable({ password: disablePass || undefined, code: disableCode || undefined })
      setDisablePass('')
      setDisableCode('')
      setRecoveryCodes(null)
      await refreshMe()
      setMsg({ ok: true, text: '已关闭双因子认证' })
    } catch (err) {
      setMsg({ ok: false, text: err instanceof Error ? err.message : '关闭 MFA 失败' })
    } finally {
      setBusyMFA(false)
    }
  }

  const handleAddSSHKey = async (e: React.FormEvent) => {
    e.preventDefault()
    setSavingKey(true)
    setMsg(null)
    try {
      await api.createUserSSHKey(keyName.trim(), keyBody.trim())
      setKeyName('')
      setKeyBody('')
      await loadKeys()
      setMsg({ ok: true, text: '个人 SSH 公钥绑定成功，现在可直接免密登录 :2222 堡垒机网关' })
    } catch (err) {
      setMsg({ ok: false, text: err instanceof Error ? err.message : '添加公钥失败' })
    } finally {
      setSavingKey(false)
    }
  }

  const handleDeleteKey = async (id: number) => {
    if (!window.confirm('确认解绑该 SSH 公钥？')) return
    try {
      await api.deleteUserSSHKey(id)
      loadKeys()
    } catch (err) {
      setMsg({ ok: false, text: err instanceof Error ? err.message : '删除失败' })
    }
  }

  return (
    <div className="fixed inset-0 z-50 bg-slate-900/60 flex items-center justify-center p-4">
      <div className="bg-white rounded-2xl shadow-2xl w-full max-w-2xl border border-slate-200 overflow-hidden max-h-[90vh] flex flex-col">
        <div className="px-5 py-4 border-b border-slate-200 flex items-center justify-between">
          <div>
            <h3 className="text-base font-semibold text-slate-900 flex items-center gap-2">
              <ShieldCheck className="h-5 w-5 text-indigo-600" />
              个人安全中心 ({user?.username})
            </h3>
            <p className="text-xs text-slate-500 mt-0.5">
              管理 TOTP 双因子认证与原生 SSH 网关 (:2222) 免密公钥
            </p>
          </div>
          <button onClick={onClose} className="text-slate-400 hover:text-slate-600">
            <X className="h-5 w-5" />
          </button>
        </div>

        <div className="px-5 pt-3 border-b border-slate-200 flex gap-2">
          <button
            onClick={() => setTab('mfa')}
            className={`inline-flex items-center gap-1.5 px-3 py-2 text-xs font-semibold border-b-2 transition-colors ${
              tab === 'mfa'
                ? 'border-indigo-600 text-indigo-700'
                : 'border-transparent text-slate-500 hover:text-slate-800'
            }`}
          >
            <Smartphone className="h-3.5 w-3.5" />
            双因子认证 (TOTP MFA)
            {user?.mfa_enabled && (
              <span className="px-1.5 py-0.5 rounded bg-emerald-100 text-emerald-700 text-[10px]">已开启</span>
            )}
          </button>
          <button
            onClick={() => setTab('keys')}
            className={`inline-flex items-center gap-1.5 px-3 py-2 text-xs font-semibold border-b-2 transition-colors ${
              tab === 'keys'
                ? 'border-indigo-600 text-indigo-700'
                : 'border-transparent text-slate-500 hover:text-slate-800'
            }`}
          >
            <KeyRound className="h-3.5 w-3.5" />
            个人 SSH 公钥 ({keys.length})
          </button>
        </div>

        <div className="p-5 overflow-y-auto space-y-4">
          {msg && (
            <div
              className={`px-3.5 py-2.5 rounded-lg text-xs border ${
                msg.ok
                  ? 'bg-emerald-50 border-emerald-200 text-emerald-800'
                  : 'bg-rose-50 border-rose-200 text-rose-800'
              }`}
            >
              {msg.text}
            </div>
          )}

          {tab === 'mfa' ? (
            <div className="space-y-4">
              {recoveryCodes && recoveryCodes.length > 0 && (
                <div className="p-4 rounded-xl bg-amber-50 border border-amber-200 space-y-2">
                  <div className="text-xs font-bold text-amber-900">
                    一次性应急恢复码（仅展示这一次，丢失手机时可替代 6 位动态码登录）：
                  </div>
                  <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
                    {recoveryCodes.map((c) => (
                      <code
                        key={c}
                        className="px-2 py-1 rounded bg-white border border-amber-300 text-xs font-mono text-center text-slate-900 select-all"
                      >
                        {c}
                      </code>
                    ))}
                  </div>
                </div>
              )}

              {!user?.mfa_enabled ? (
                !setupData ? (
                  <div className="p-5 rounded-xl bg-slate-50 border border-slate-200 space-y-3">
                    <div className="text-sm font-semibold text-slate-800">尚未绑定 TOTP 动态口令</div>
                    <p className="text-xs text-slate-500">
                      绑定 Google Authenticator / 微软验证器 / 1Password 后，Web 登录与原生 `:2222` 网关将受到动态口令与防重放保护。
                    </p>
                    <button
                      onClick={handleStartMFASetup}
                      disabled={busyMFA}
                      className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg text-xs font-semibold bg-indigo-600 hover:bg-indigo-700 text-white disabled:opacity-50"
                    >
                      <Smartphone className="h-3.5 w-3.5" />
                      {busyMFA ? '生成中...' : '生成离线绑定二维码'}
                    </button>
                  </div>
                ) : (
                  <form onSubmit={handleEnableMFA} className="p-4 rounded-xl border border-indigo-200 bg-indigo-50/40 space-y-4">
                    <div className="flex flex-col sm:flex-row items-center gap-5">
                      <img
                        src={setupData.qr_data_url}
                        alt="TOTP QR"
                        className="w-40 h-40 rounded-lg border border-slate-200 bg-white p-1.5 shrink-0"
                      />
                      <div className="space-y-2 text-xs text-slate-700 flex-1">
                        <div className="font-semibold text-slate-900">第 1 步：使用验证器 App 扫描左侧二维码</div>
                        <div className="text-slate-500">若无法扫码，可手动录入以下 Base32 密钥：</div>
                        <code className="block px-3 py-2 rounded-lg bg-white border border-slate-200 font-mono text-indigo-700 select-all break-all">
                          {setupData.secret}
                        </code>
                        <div className="font-semibold text-slate-900 pt-1">第 2 步：输入 6 位动态验证码激活</div>
                        <div className="flex items-center gap-2">
                          <input
                            required
                            value={otpCode}
                            onChange={(e) => setOtpCode(e.target.value)}
                            placeholder="6 位数字"
                            className="w-36 px-3 py-2 rounded-lg border border-slate-300 bg-white font-mono text-sm tracking-widest"
                          />
                          <button
                            type="submit"
                            disabled={busyMFA}
                            className="inline-flex items-center gap-1 px-4 py-2 rounded-lg text-xs font-semibold bg-indigo-600 hover:bg-indigo-700 text-white disabled:opacity-50"
                          >
                            <CheckCircle2 className="h-3.5 w-3.5" />
                            验证并启用
                          </button>
                        </div>
                      </div>
                    </div>
                  </form>
                )
              ) : (
                <form onSubmit={handleDisableMFA} className="p-4 rounded-xl border border-slate-200 bg-slate-50 space-y-3">
                  <div className="flex items-center gap-2 text-sm font-semibold text-emerald-700">
                    <CheckCircle2 className="h-4 w-4" />
                    当前账号已开启 TOTP 双因子认证保护
                  </div>
                  <p className="text-xs text-slate-500">
                    如需解绑或更换手机，请提供当前登录密码或有效 6 位动态验证码确认操作：
                  </p>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <input
                      type="password"
                      value={disablePass}
                      onChange={(e) => setDisablePass(e.target.value)}
                      placeholder="当前登录密码（二选一）"
                      className="px-3 py-2 rounded-lg border border-slate-300 bg-white text-xs"
                    />
                    <input
                      value={disableCode}
                      onChange={(e) => setDisableCode(e.target.value)}
                      placeholder="或 6 位动态验证码 / 恢复码"
                      className="px-3 py-2 rounded-lg border border-slate-300 bg-white text-xs font-mono"
                    />
                  </div>
                  <button
                    type="submit"
                    disabled={busyMFA}
                    className="px-3.5 py-2 rounded-lg text-xs font-semibold bg-rose-600 hover:bg-rose-700 text-white disabled:opacity-50"
                  >
                    关闭双因子认证
                  </button>
                </form>
              )}
            </div>
          ) : (
            <div className="space-y-4">
              <form onSubmit={handleAddSSHKey} className="p-4 rounded-xl bg-slate-50 border border-slate-200 space-y-3">
                <div className="text-xs font-semibold text-slate-800">
                  绑定新公钥（仅允许 ed25519 / ecdsa / &ge;2048 位 RSA 强密钥）
                </div>
                <input
                  required
                  value={keyName}
                  onChange={(e) => setKeyName(e.target.value)}
                  placeholder="设备备注，如 MacBook Pro Ed25519"
                  className="w-full px-3 py-2 rounded-lg border border-slate-300 bg-white text-xs"
                />
                <textarea
                  required
                  rows={3}
                  value={keyBody}
                  onChange={(e) => setKeyBody(e.target.value)}
                  placeholder="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI... user@laptop"
                  className="w-full px-3 py-2 rounded-lg border border-slate-300 bg-white text-xs font-mono"
                />
                <button
                  type="submit"
                  disabled={savingKey}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-semibold bg-indigo-600 hover:bg-indigo-700 text-white disabled:opacity-50"
                >
                  <Plus className="h-3.5 w-3.5" />
                  {savingKey ? '校验并绑定...' : '添加 SSH 公钥'}
                </button>
              </form>

              <div className="space-y-2">
                {keys.length === 0 ? (
                  <div className="text-center py-6 text-xs text-slate-400">暂未绑定任何个人 SSH 公钥</div>
                ) : (
                  keys.map((k) => (
                    <div
                      key={k.id}
                      className="p-3 rounded-xl border border-slate-200 flex items-center justify-between gap-3"
                    >
                      <div className="min-w-0">
                        <div className="flex items-center gap-2">
                          <span className="text-xs font-semibold text-slate-900">{k.name}</span>
                          <span className="px-1.5 py-0.5 rounded bg-slate-100 text-[10px] font-mono text-slate-600">
                            {k.key_type}
                          </span>
                        </div>
                        <div className="text-[11px] font-mono text-indigo-700 truncate mt-0.5">{k.fingerprint}</div>
                        <div className="text-[11px] text-slate-400 mt-0.5">
                          绑定于 {formatDateTime(k.created_at)}
                          {k.last_used_at ? ` · 最近使用 ${formatDateTime(k.last_used_at)}` : ''}
                        </div>
                      </div>
                      <button
                        onClick={() => handleDeleteKey(k.id)}
                        className="p-2 rounded-lg text-slate-400 hover:text-rose-600 hover:bg-rose-50"
                        title="解绑公钥"
                      >
                        <Trash2 className="h-4 w-4" />
                      </button>
                    </div>
                  ))
                )}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  )
}
