import React, { useCallback, useEffect, useState } from 'react'
import {
  Bell,
  CheckCircle2,
  Droplets,
  Plus,
  Send,
  Trash2,
  X,
} from 'lucide-react'
import { api } from '../api'
import type { NotifyChannel, NotifyChannelType, SSHSettings } from '../types'
import { formatDateTime } from '../utils/format'

interface Props {
  settings: SSHSettings
  onSettingsUpdated: (s: SSHSettings) => void
  onClose: () => void
}

const CHANNEL_TYPE_META: Record<
  NotifyChannelType,
  {
    label: string
    placeholder: string
    urlLabel?: string
    urlOptional?: boolean
    secretLabel: string
    secretPlaceholder: string
    secretRequired?: boolean
    hint?: string
  }
> = {
  slack: {
    label: 'Slack (Block Kit)',
    placeholder: 'https://hooks.slack.com/services/T00000000/B00000000/XXXXXXXXXXXXXXXX',
    secretLabel: '可选扩展令牌',
    secretPlaceholder: 'Incoming Webhook 留空即可',
  },
  teams: {
    label: 'Microsoft Teams',
    placeholder: 'https://your-org.webhook.office.com/webhookb2/...',
    secretLabel: '可选密钥',
    secretPlaceholder: 'Adaptive Card Webhook 留空即可',
  },
  pagerduty: {
    label: 'PagerDuty (Events v2)',
    placeholder: 'https://events.pagerduty.com/v2/enqueue（留空使用官方默认地址）',
    urlLabel: 'Events API v2 地址（留空自动填官方地址）',
    urlOptional: true,
    secretLabel: 'Integration / Routing Key *',
    secretPlaceholder: '32 位 PagerDuty Events API v2 Routing Key',
    secretRequired: true,
    hint: 'PagerDuty 自动按主机+规则生成 dedup_key 去重，并将 CRITICAL/HIGH/MEDIUM/LOW 映射为对应故障级别。',
  },
  discord: {
    label: 'Discord Webhook',
    placeholder: 'https://discord.com/api/webhooks/123456789/abcdefg...',
    secretLabel: '可选密钥',
    secretPlaceholder: '留空即可',
  },
  email: {
    label: '邮件通知 (SMTP / SES / SendGrid)',
    urlLabel: 'SMTP 连接 URI *',
    placeholder: 'smtp://user@smtp.sendgrid.net:587?from=alerts@corp.com&to=secops@corp.com',
    secretLabel: 'SMTP 密码 / App Key',
    secretPlaceholder: 'SMTP 认证密码或 Amazon SES / SendGrid API Key',
    hint: '支持 smtp:// (STARTTLS) 与 smtps:// (隐式 TLS 465)；多个收件人可用逗号分隔，如 to=a@corp.com,b@corp.com；内网免密中继可省略用户名与密码。',
  },
  feishu: {
    label: '飞书机器人',
    placeholder: 'https://open.feishu.cn/open-apis/bot/v2/hook/xxxx',
    secretLabel: '签名密钥 Secret（可选）',
    secretPlaceholder: '飞书机器人签名校验密钥',
  },
  dingtalk: {
    label: '钉钉机器人',
    placeholder: 'https://oapi.dingtalk.com/robot/send?access_token=xxxx',
    secretLabel: '加签密钥 Secret（可选）',
    secretPlaceholder: 'SECxxxx 钉钉加签密钥',
  },
  wecom: {
    label: '企业微信机器人',
    placeholder: 'https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=xxxx',
    secretLabel: '可选密钥',
    secretPlaceholder: '企业微信群机器人留空即可',
  },
  webhook: {
    label: '通用 Webhook (JSON)',
    placeholder: 'https://your-siem.internal/api/webhook',
    secretLabel: 'HMAC-SHA256 签名密钥（可选）',
    secretPlaceholder: '自动附加 X-Audit-Signature 请求头',
  },
}

export function NotifySettingsModal({ settings, onSettingsUpdated, onClose }: Props) {
  const [wmEnabled, setWmEnabled] = useState(settings.watermark_enabled)
  const [wmText, setWmText] = useState(settings.watermark_text || 'OpAudit')
  const [savingWm, setSavingWm] = useState(false)

  const [channels, setChannels] = useState<NotifyChannel[]>([])
  const [loadingCh, setLoadingCh] = useState(false)
  const [testingId, setTestingId] = useState<number | null>(null)
  const [msg, setMsg] = useState<{ type: 'ok' | 'err'; text: string } | null>(null)

  const [adding, setAdding] = useState(false)
  const [name, setName] = useState('')
  const [type, setType] = useState<NotifyChannelType>('feishu')
  const [url, setUrl] = useState('')
  const [secret, setSecret] = useState('')
  const [minSev, setMinSev] = useState('HIGH')
  const [evTypes, setEvTypes] = useState('BLOCKED,ALERT')
  const [savingCh, setSavingCh] = useState(false)

  const flash = (type: 'ok' | 'err', text: string) => {
    setMsg({ type, text })
    window.setTimeout(() => {
      setMsg((cur) => (cur?.text === text ? null : cur))
    }, 4500)
  }

  const loadChannels = useCallback(async () => {
    setLoadingCh(true)
    try {
      const res = await api.listNotifyChannels()
      setChannels(res.items || [])
    } catch (err) {
      flash('err', err instanceof Error ? err.message : '加载告警渠道失败')
    } finally {
      setLoadingCh(false)
    }
  }, [])

  useEffect(() => {
    loadChannels()
  }, [loadChannels])

  const handleSaveWatermark = async (e: React.FormEvent) => {
    e.preventDefault()
    setSavingWm(true)
    try {
      const res = await api.updateSSHSettings({
        watermark_enabled: wmEnabled,
        watermark_text: wmText.trim(),
      })
      onSettingsUpdated(res.settings)
      flash('ok', '终端防截屏水印设置已保存并立即生效')
    } catch (err) {
      flash('err', err instanceof Error ? err.message : '保存水印设置失败')
    } finally {
      setSavingWm(false)
    }
  }

  const handleAddChannel = async (e: React.FormEvent) => {
    e.preventDefault()
    setSavingCh(true)
    try {
      await api.createNotifyChannel({
        name: name.trim() || CHANNEL_TYPE_META[type].label,
        type,
        webhook_url: url.trim(),
        secret: secret.trim() || undefined,
        enabled: true,
        min_severity: minSev,
        event_types: evTypes.trim() || 'BLOCKED,ALERT',
      })
      setName('')
      setUrl('')
      setSecret('')
      setAdding(false)
      flash('ok', '告警通知渠道已添加')
      loadChannels()
    } catch (err) {
      flash('err', err instanceof Error ? err.message : '添加失败')
    } finally {
      setSavingCh(false)
    }
  }

  const handleToggleEnabled = async (ch: NotifyChannel) => {
    try {
      await api.updateNotifyChannel(ch.id, { enabled: !ch.enabled })
      loadChannels()
    } catch (err) {
      flash('err', err instanceof Error ? err.message : '更新状态失败')
    }
  }

  const handleTest = async (ch: NotifyChannel) => {
    setTestingId(ch.id)
    try {
      const res = await api.testNotifyChannel(ch.id)
      if (res.ok) {
        flash('ok', `「${ch.name}」测试消息发送成功！`)
      } else {
        flash('err', `「${ch.name}」测试失败: ${res.error || '请检查 Webhook 地址与签名密钥'}`)
      }
      loadChannels()
    } catch (err) {
      flash('err', err instanceof Error ? err.message : '发送测试失败')
    } finally {
      setTestingId(null)
    }
  }

  const handleDelete = async (ch: NotifyChannel) => {
    if (!window.confirm(`确认删除告警渠道「${ch.name}」？`)) return
    try {
      await api.deleteNotifyChannel(ch.id)
      flash('ok', `已删除渠道 ${ch.name}`)
      loadChannels()
    } catch (err) {
      flash('err', err instanceof Error ? err.message : '删除失败')
    }
  }

  return (
    <div className="fixed inset-0 z-50 bg-slate-900/65 backdrop-blur-xs flex items-center justify-center p-4">
      <div className="bg-white rounded-2xl shadow-2xl border border-slate-200 w-full max-w-2xl max-h-[90vh] flex flex-col overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200 flex items-center justify-between">
          <div>
            <h3 className="text-base font-semibold text-slate-900">终端水印与实时告警通知设置</h3>
            <p className="text-xs text-slate-500 mt-0.5">
              配置网页终端防截屏动态水印，以及 Slack / Microsoft Teams / PagerDuty / Discord / Email / 飞书 / 钉钉 / 企业微信 / Webhook 高危实时推送
            </p>
          </div>
          <button onClick={onClose} className="text-slate-400 hover:text-slate-600">
            <X className="h-5 w-5" />
          </button>
        </div>

        <div className="p-5 space-y-6 overflow-y-auto">
          {msg && (
            <div
              className={`px-3.5 py-2.5 rounded-xl text-xs border flex items-center justify-between ${
                msg.type === 'ok'
                  ? 'bg-emerald-50 border-emerald-200 text-emerald-800'
                  : 'bg-rose-50 border-rose-200 text-rose-800'
              }`}
            >
              <span>{msg.text}</span>
              <button onClick={() => setMsg(null)} className="opacity-70 hover:opacity-100">
                <X className="h-3.5 w-3.5" />
              </button>
            </div>
          )}

          {/* 1. 终端防截屏动态水印 */}
          <form onSubmit={handleSaveWatermark} className="p-4 rounded-xl bg-slate-50 border border-slate-200 space-y-3">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2 font-semibold text-sm text-slate-900">
                <Droplets className="h-4 w-4 text-sky-600" />
                网页终端动态防截屏水印
              </div>
              <label className="inline-flex items-center gap-2 text-xs font-medium text-slate-700 cursor-pointer">
                <input
                  type="checkbox"
                  checked={wmEnabled}
                  onChange={(e) => setWmEnabled(e.target.checked)}
                  className="rounded border-slate-300 text-indigo-600"
                />
                启用动态水印（叠加操作人 + IP + 主机 + 实时时间）
              </label>
            </div>
            <div className="flex items-center gap-2.5">
              <input
                value={wmText}
                onChange={(e) => setWmText(e.target.value)}
                maxLength={64}
                placeholder="水印前缀（如：公司名称 / 机密审计）"
                className="flex-1 px-3 py-1.5 rounded-lg border border-slate-300 text-xs bg-white focus:outline-none focus:ring-2 focus:ring-indigo-500"
              />
              <button
                type="submit"
                disabled={savingWm}
                className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg text-xs font-semibold bg-indigo-600 hover:bg-indigo-700 text-white disabled:opacity-50"
              >
                <CheckCircle2 className="h-3.5 w-3.5" />
                {savingWm ? '保存中...' : '保存水印'}
              </button>
            </div>
          </form>

          {/* 2. 飞书 / 钉钉 / 企业微信 / Webhook 告警通知渠道 */}
          <div className="space-y-3">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2 font-semibold text-sm text-slate-900">
                <Bell className="h-4 w-4 text-amber-500" />
                实时告警推送渠道（同时覆盖 eBPF 内核阻断与 SSH 堡垒机阻断）
              </div>
              <button
                type="button"
                onClick={() => setAdding((v) => !v)}
                className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg text-xs font-semibold bg-slate-900 hover:bg-slate-800 text-white"
              >
                <Plus className="h-3.5 w-3.5" />
                {adding ? '收起表单' : '新增渠道'}
              </button>
            </div>

            {adding && (
              <form onSubmit={handleAddChannel} className="p-4 rounded-xl bg-indigo-50/50 border border-indigo-200 space-y-3">
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <div>
                    <label className="block text-xs font-medium text-slate-700 mb-1">渠道类型</label>
                    <select
                      value={type}
                      onChange={(e) => setType(e.target.value as NotifyChannelType)}
                      className="w-full px-2.5 py-1.5 rounded-lg border border-slate-300 text-xs bg-white"
                    >
                      <optgroup label="欧美 / 国际主流 (Global Enterprise)">
                        <option value="slack">Slack Incoming Webhook (Block Kit)</option>
                        <option value="teams">Microsoft Teams (Adaptive Card)</option>
                        <option value="pagerduty">PagerDuty On-Call (Events API v2)</option>
                        <option value="discord">Discord Webhook (Embed)</option>
                        <option value="email">邮件通知 (SMTP / Amazon SES / SendGrid)</option>
                      </optgroup>
                      <optgroup label="中国企业办公 (China Enterprise)">
                        <option value="feishu">飞书机器人 (Feishu / Lark)</option>
                        <option value="dingtalk">钉钉机器人 (DingTalk)</option>
                        <option value="wecom">企业微信机器人 (WeCom)</option>
                      </optgroup>
                      <optgroup label="通用集成 (Generic)">
                        <option value="webhook">通用 Webhook (JSON + HMAC)</option>
                      </optgroup>
                    </select>
                  </div>
                  <div>
                    <label className="block text-xs font-medium text-slate-700 mb-1">渠道名称</label>
                    <input
                      value={name}
                      onChange={(e) => setName(e.target.value)}
                      placeholder="如：SecOps Slack / PagerDuty On-Call / 安全告警群"
                      className="w-full px-2.5 py-1.5 rounded-lg border border-slate-300 text-xs bg-white"
                    />
                  </div>
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">
                    {CHANNEL_TYPE_META[type].urlLabel || 'Webhook 地址 *'}
                  </label>
                  <input
                    required={!CHANNEL_TYPE_META[type].urlOptional}
                    value={url}
                    onChange={(e) => setUrl(e.target.value)}
                    placeholder={CHANNEL_TYPE_META[type].placeholder}
                    className="w-full px-2.5 py-1.5 rounded-lg border border-slate-300 text-xs font-mono bg-white"
                  />
                  {CHANNEL_TYPE_META[type].hint && (
                    <p className="text-[11px] text-slate-500 mt-1">{CHANNEL_TYPE_META[type].hint}</p>
                  )}
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                  <div>
                    <label className="block text-xs font-medium text-slate-700 mb-1">
                      {CHANNEL_TYPE_META[type].secretLabel}
                    </label>
                    <input
                      type="password"
                      required={CHANNEL_TYPE_META[type].secretRequired}
                      value={secret}
                      onChange={(e) => setSecret(e.target.value)}
                      placeholder={CHANNEL_TYPE_META[type].secretPlaceholder}
                      className="w-full px-2.5 py-1.5 rounded-lg border border-slate-300 text-xs bg-white"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-medium text-slate-700 mb-1">最低告警级别</label>
                    <select
                      value={minSev}
                      onChange={(e) => setMinSev(e.target.value)}
                      className="w-full px-2.5 py-1.5 rounded-lg border border-slate-300 text-xs bg-white"
                    >
                      <option value="CRITICAL">仅 CRITICAL</option>
                      <option value="HIGH">HIGH 及以上（推荐）</option>
                      <option value="MEDIUM">MEDIUM 及以上</option>
                      <option value="LOW">全部级别</option>
                    </select>
                  </div>
                  <div>
                    <label className="block text-xs font-medium text-slate-700 mb-1">触发事件类型</label>
                    <select
                      value={evTypes}
                      onChange={(e) => setEvTypes(e.target.value)}
                      className="w-full px-2.5 py-1.5 rounded-lg border border-slate-300 text-xs bg-white"
                    >
                      <option value="BLOCKED,ALERT">阻断 + 告警 (BLOCKED,ALERT)</option>
                      <option value="BLOCKED">仅阻断 (BLOCKED)</option>
                    </select>
                  </div>
                </div>
                <div className="flex justify-end gap-2">
                  <button
                    type="button"
                    onClick={() => setAdding(false)}
                    className="px-3 py-1.5 rounded-lg text-xs text-slate-600 hover:bg-slate-200/70"
                  >
                    取消
                  </button>
                  <button
                    type="submit"
                    disabled={savingCh}
                    className="px-3.5 py-1.5 rounded-lg text-xs font-semibold bg-indigo-600 hover:bg-indigo-700 text-white disabled:opacity-50"
                  >
                    {savingCh ? '添加中...' : '确认添加'}
                  </button>
                </div>
              </form>
            )}

            {loadingCh && channels.length === 0 ? (
              <div className="text-xs text-slate-400 text-center py-6">加载中...</div>
            ) : channels.length === 0 ? (
              <div className="p-6 rounded-xl border border-dashed border-slate-300 text-center text-xs text-slate-400">
                暂未配置外部告警通道。点击右上角「新增渠道」对接 Slack、Teams、PagerDuty、Discord、SMTP 邮件、飞书、钉钉、企业微信或 Webhook。
              </div>
            ) : (
              <div className="space-y-2">
                {channels.map((ch) => (
                  <div
                    key={ch.id}
                    className="p-3 rounded-xl border border-slate-200 bg-white flex flex-col sm:flex-row sm:items-center justify-between gap-2.5"
                  >
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-semibold text-xs text-slate-900">{ch.name}</span>
                        <span className="px-1.5 py-0.5 rounded bg-indigo-50 text-indigo-700 border border-indigo-200 text-[10px] font-medium">
                          {CHANNEL_TYPE_META[ch.type]?.label || ch.type}
                        </span>
                        <span className="px-1.5 py-0.5 rounded bg-slate-100 text-slate-600 text-[10px] font-mono">
                          ≥ {ch.min_severity} · {ch.event_types}
                        </span>
                        {ch.has_secret && (
                          <span className="px-1.5 py-0.5 rounded bg-emerald-50 text-emerald-700 text-[10px]">
                            已加签
                          </span>
                        )}
                      </div>
                      <div className="text-[11px] font-mono text-slate-400 truncate mt-0.5">{ch.webhook_url}</div>
                      {ch.last_sent_at && (
                        <div className="text-[10px] mt-0.5 text-slate-500">
                          最近发送: {formatDateTime(ch.last_sent_at)} ·{' '}
                          <span className={ch.last_status === 'success' ? 'text-emerald-600' : 'text-rose-600'}>
                            {ch.last_status === 'success' ? '成功' : `失败 (${ch.last_error})`}
                          </span>
                        </div>
                      )}
                    </div>
                    <div className="flex items-center gap-1.5 shrink-0">
                      <button
                        type="button"
                        onClick={() => handleToggleEnabled(ch)}
                        className={`px-2 py-1 rounded text-[11px] font-medium border ${
                          ch.enabled
                            ? 'bg-emerald-50 text-emerald-700 border-emerald-200'
                            : 'bg-slate-100 text-slate-500 border-slate-200'
                        }`}
                      >
                        {ch.enabled ? '已启用' : '已暂停'}
                      </button>
                      <button
                        type="button"
                        disabled={testingId === ch.id}
                        onClick={() => handleTest(ch)}
                        className="inline-flex items-center gap-1 px-2.5 py-1 rounded text-[11px] font-medium bg-indigo-50 hover:bg-indigo-100 text-indigo-700 border border-indigo-200 disabled:opacity-50"
                      >
                        <Send className="h-3 w-3" />
                        {testingId === ch.id ? '发送中...' : '发测试'}
                      </button>
                      <button
                        type="button"
                        onClick={() => handleDelete(ch)}
                        className="p-1.5 rounded text-slate-400 hover:text-rose-600 hover:bg-rose-50"
                        title="删除渠道"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  )
}
