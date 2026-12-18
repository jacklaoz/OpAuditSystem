import React, { useCallback, useEffect, useState } from 'react'
import { useNavigate, useSearchParams } from 'react-router-dom'
import {
  CheckCircle2,
  ChevronLeft,
  ChevronRight,
  Download,
  Play,
  Search,
  X,
} from 'lucide-react'
import { api } from '../api'
import { useAuth } from '../context/AuthContext'
import type { Agent, AuditEvent } from '../types'
import { eventStatusLabel, formatDateTime, formatRelSec, severityBadgeClass } from '../utils/format'

export function EventsPage() {
  const { isAdmin } = useAuth()
  const navigate = useNavigate()
  const [searchParams] = useSearchParams()

  const [items, setItems] = useState<AuditEvent[]>([])
  const [total, setTotal] = useState(0)
  const [page, setPage] = useState(1)
  const pageSize = 20
  const [loading, setLoading] = useState(false)

  // Filters
  const [agents, setAgents] = useState<Agent[]>([])
  const [agentId, setAgentId] = useState(searchParams.get('agent_id') || '')
  const [q, setQ] = useState(searchParams.get('q') || '')
  const [eventType, setEventType] = useState('')
  const [severity, setSeverity] = useState('')
  const [source, setSource] = useState('')
  const [status, setStatus] = useState('')
  const [fromDate, setFromDate] = useState('')
  const [toDate, setToDate] = useState('')

  useEffect(() => {
    api.listAgents().then((res) => setAgents(res.items || [])).catch(() => {})
  }, [])

  // Handle Modal
  const [activeEvent, setActiveEvent] = useState<AuditEvent | null>(null)
  const [handleStatus, setHandleStatus] = useState('resolved')
  const [handleNote, setHandleNote] = useState('')
  const [saving, setSaving] = useState(false)

  const currentParams = useCallback(
    () => ({
      q,
      agent_id: agentId,
      event_type: eventType,
      severity,
      source,
      status,
      from: fromDate,
      to: toDate,
    }),
    [q, agentId, eventType, severity, source, status, fromDate, toDate]
  )

  const fetchEvents = useCallback(async () => {
    setLoading(true)
    try {
      const res = await api.listEvents({
        ...currentParams(),
        page,
        page_size: pageSize,
      })
      setItems(res.items || [])
      setTotal(res.total || 0)
    } finally {
      setLoading(false)
    }
  }, [currentParams, page])

  useEffect(() => {
    fetchEvents()
  }, [fetchEvents])

  const openHandleModal = (ev: AuditEvent) => {
    setActiveEvent(ev)
    setHandleStatus(ev.status === 'open' ? 'resolved' : ev.status)
    setHandleNote(ev.note || '')
  }

  const submitHandle = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!activeEvent) return
    setSaving(true)
    try {
      await api.updateEventStatus(activeEvent.id, handleStatus, handleNote)
      setActiveEvent(null)
      fetchEvents()
    } catch (err) {
      alert(err instanceof Error ? err.message : '处置失败')
    } finally {
      setSaving(false)
    }
  }

  const totalPages = Math.max(1, Math.ceil(total / pageSize))

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold text-slate-900">安全审计日志中心</h1>
          <p className="text-xs text-slate-500 mt-0.5">
            多维度检索 BPF LSM / Tracepoint 高危阻断、告警与限流截断事件，支持导出与一键定位终端录像
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            onClick={() => api.exportEvents(currentParams(), 'csv')}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs font-medium bg-white border border-slate-200 hover:bg-slate-50 text-slate-700 shadow-sm"
          >
            <Download className="h-3.5 w-3.5 text-emerald-600" />
            导出 CSV
          </button>
          <button
            onClick={() => api.exportEvents(currentParams(), 'json')}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs font-medium bg-white border border-slate-200 hover:bg-slate-50 text-slate-700 shadow-sm"
          >
            <Download className="h-3.5 w-3.5 text-indigo-600" />
            导出 JSON
          </button>
        </div>
      </div>

      {/* Filters */}
      <div className="bg-white rounded-xl border border-slate-200 p-4 shadow-sm space-y-3">
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-6 gap-3">
          <div className="lg:col-span-2 relative">
            <Search className="h-4 w-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={q}
              onChange={(e) => {
                setQ(e.target.value)
                setPage(1)
              }}
              placeholder="搜索规则ID / 命令 / 目标路径 / 用户名 / 备注..."
              className="w-full pl-9 pr-3 py-2 rounded-lg border border-slate-200 text-xs focus:outline-none focus:ring-2 focus:ring-indigo-500"
            />
          </div>

          <select
            value={eventType}
            onChange={(e) => {
              setEventType(e.target.value)
              setPage(1)
            }}
            className="px-3 py-2 rounded-lg border border-slate-200 text-xs bg-white"
          >
            <option value="">全部事件类型</option>
            <option value="BLOCKED">阻断 (BLOCKED)</option>
            <option value="ALERT">告警 (ALERT)</option>
            <option value="TRUNCATED">限流截断 (TRUNCATED)</option>
          </select>

          <select
            value={severity}
            onChange={(e) => {
              setSeverity(e.target.value)
              setPage(1)
            }}
            className="px-3 py-2 rounded-lg border border-slate-200 text-xs bg-white"
          >
            <option value="">全部风险级别</option>
            <option value="CRITICAL">CRITICAL</option>
            <option value="HIGH">HIGH</option>
            <option value="MEDIUM">MEDIUM</option>
            <option value="LOW">LOW</option>
          </select>

          <select
            value={source}
            onChange={(e) => {
              setSource(e.target.value)
              setPage(1)
            }}
            className="px-3 py-2 rounded-lg border border-slate-200 text-xs bg-white"
          >
            <option value="">全部拦截来源</option>
            <option value="lsm:bprm_check">BPF LSM bprm_check</option>
            <option value="lsm:file_open">BPF LSM file_open</option>
            <option value="lsm:unlink">BPF LSM unlink</option>
            <option value="lsm:rmdir">BPF LSM rmdir</option>
            <option value="lsm:rename">BPF LSM rename</option>
            <option value="tp:exec">Tracepoint exec</option>
          </select>

          <select
            value={status}
            onChange={(e) => {
              setStatus(e.target.value)
              setPage(1)
            }}
            className="px-3 py-2 rounded-lg border border-slate-200 text-xs bg-white"
          >
            <option value="">全部处置状态</option>
            <option value="open">待处置</option>
            <option value="acknowledged">已确认</option>
            <option value="resolved">已处置</option>
            <option value="false_positive">误报忽略</option>
          </select>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <select
            value={agentId}
            onChange={(e) => {
              setAgentId(e.target.value)
              setPage(1)
            }}
            className="px-2.5 py-1.5 rounded-lg border border-slate-200 text-xs bg-white text-slate-700"
          >
            <option value="">全部主机节点</option>
            {agents.map((ag) => (
              <option key={ag.agent_id} value={ag.agent_id}>
                主机：{ag.hostname} ({ag.ip || ag.agent_id})
              </option>
            ))}
          </select>

          <div className="flex items-center gap-2 text-xs text-slate-500">
            <span>时间范围：</span>
            <input
              type="date"
              value={fromDate}
              onChange={(e) => {
                setFromDate(e.target.value)
                setPage(1)
              }}
              className="px-2.5 py-1.5 rounded-lg border border-slate-200 text-xs text-slate-700"
            />
            <span>至</span>
            <input
              type="date"
              value={toDate}
              onChange={(e) => {
                setToDate(e.target.value)
                setPage(1)
              }}
              className="px-2.5 py-1.5 rounded-lg border border-slate-200 text-xs text-slate-700"
            />
          </div>
          {(q || agentId || eventType || severity || source || status || fromDate || toDate) && (
            <button
              onClick={() => {
                setQ('')
                setAgentId('')
                setEventType('')
                setSeverity('')
                setSource('')
                setStatus('')
                setFromDate('')
                setToDate('')
                setPage(1)
              }}
              className="text-xs text-indigo-600 hover:underline font-medium"
            >
              重置筛选条件
            </button>
          )}
        </div>
      </div>

      {/* Table */}
      <div className="bg-white rounded-xl border border-slate-200 shadow-sm overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="bg-slate-50 text-[11px] uppercase text-slate-500 border-b border-slate-200">
                <th className="py-3 px-4 font-semibold">发生时间 / 主机</th>
                <th className="py-3 px-4 font-semibold">类型 / 级别</th>
                <th className="py-3 px-4 font-semibold">规则 / 内核来源</th>
                <th className="py-3 px-4 font-semibold">身份 / 终端</th>
                <th className="py-3 px-4 font-semibold">高危命令与目标</th>
                <th className="py-3 px-4 font-semibold">处置状态</th>
                <th className="py-3 px-4 font-semibold text-right">操作</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 text-xs">
              {loading && items.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-12 text-center text-slate-400">
                    正在检索审计日志...
                  </td>
                </tr>
              ) : items.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-12 text-center text-slate-400">
                    无匹配的审计事件记录
                  </td>
                </tr>
              ) : (
                items.map((ev) => {
                  const st = eventStatusLabel(ev.status)
                  return (
                    <tr key={ev.id} className="hover:bg-slate-50/80">
                      <td className="py-3 px-4 font-mono text-slate-600 whitespace-nowrap">
                        <div>{formatDateTime(ev.occurred_at)}</div>
                        <div className="flex items-center gap-1.5 mt-0.5">
                          <span className="px-1.5 py-0.5 rounded bg-slate-100 border border-slate-200 text-[10px] font-semibold text-slate-700">
                            {ev.hostname || 'local'}
                          </span>
                          {ev.session_id && (
                            <span className="text-[10px] text-slate-400">@{formatRelSec(ev.rel_sec)}</span>
                          )}
                        </div>
                      </td>
                      <td className="py-3 px-4 whitespace-nowrap">
                        <div className="flex items-center gap-1.5">
                          <span
                            className={`px-1.5 py-0.5 rounded text-[11px] font-semibold ${
                              ev.event_type === 'BLOCKED'
                                ? 'bg-rose-600 text-white'
                                : ev.event_type === 'ALERT'
                                ? 'bg-amber-500 text-white'
                                : 'bg-slate-500 text-white'
                            }`}
                          >
                            {ev.event_type}
                          </span>
                          <span className={`px-1.5 py-0.5 rounded text-[11px] font-medium ${severityBadgeClass(ev.severity)}`}>
                            {ev.severity}
                          </span>
                        </div>
                      </td>
                      <td className="py-3 px-4">
                        <div className="font-mono font-semibold text-slate-800">{ev.rule_id}</div>
                        <div className="font-mono text-[11px] text-slate-400">{ev.source}</div>
                      </td>
                      <td className="py-3 px-4 whitespace-nowrap">
                        <div className="font-medium text-slate-800">
                          {ev.username}{' '}
                          <span className="font-mono text-[11px] text-slate-400">(uid={ev.login_uid})</span>
                        </div>
                        <div className="font-mono text-[11px] text-slate-400">
                          {ev.tty_name} · pid={ev.pid}
                        </div>
                      </td>
                      <td className="py-3 px-4 max-w-xs">
                        <div className="font-mono truncate" title={`${ev.binary} ${ev.target}`}>
                          <span className="font-semibold text-indigo-700">{ev.binary || '-'}</span>{' '}
                          <span className="text-slate-700">{ev.target}</span>
                        </div>
                        {ev.note && (
                          <div className="text-[11px] text-slate-500 truncate mt-0.5" title={ev.note}>
                            备注：{ev.note}
                          </div>
                        )}
                      </td>
                      <td className="py-3 px-4 whitespace-nowrap">
                        <span className={`px-2 py-0.5 rounded text-[11px] font-medium ${st.cls}`}>{st.text}</span>
                        {ev.handled_by && (
                          <div className="text-[10px] text-slate-400 mt-0.5">by {ev.handled_by}</div>
                        )}
                      </td>
                      <td className="py-3 px-4 text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-1.5">
                          {ev.session_id && (
                            <button
                              onClick={() => navigate(`/sessions?play=${ev.session_id}&t=${ev.rel_sec}`)}
                              className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md bg-indigo-50 hover:bg-indigo-100 text-indigo-700 font-medium"
                              title="跳转至录像事发时间点回放"
                            >
                              <Play className="h-3 w-3 fill-current" />
                              回放
                            </button>
                          )}
                          {isAdmin && (
                            <button
                              onClick={() => openHandleModal(ev)}
                              className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md border border-slate-200 hover:bg-slate-100 text-slate-700 font-medium"
                            >
                              <CheckCircle2 className="h-3 w-3 text-emerald-600" />
                              处置
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  )
                })
              )}
            </tbody>
          </table>
        </div>

        <div className="px-4 py-3 border-t border-slate-200 bg-slate-50/70 flex items-center justify-between text-xs text-slate-600">
          <span>
            共 <strong>{total}</strong> 条审计事件 · 第 {page} / {totalPages} 页
          </span>
          <div className="flex items-center gap-1.5">
            <button
              disabled={page <= 1}
              onClick={() => setPage((p) => Math.max(1, p - 1))}
              className="p-1.5 rounded border border-slate-200 bg-white hover:bg-slate-50 disabled:opacity-40"
            >
              <ChevronLeft className="h-4 w-4" />
            </button>
            <button
              disabled={page >= totalPages}
              onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
              className="p-1.5 rounded border border-slate-200 bg-white hover:bg-slate-50 disabled:opacity-40"
            >
              <ChevronRight className="h-4 w-4" />
            </button>
          </div>
        </div>
      </div>

      {/* Admin Disposition Modal */}
      {activeEvent && (
        <div className="fixed inset-0 z-50 bg-slate-900/60 flex items-center justify-center p-4">
          <div className="bg-white rounded-xl shadow-2xl w-full max-w-lg border border-slate-200 overflow-hidden">
            <div className="px-5 py-4 border-b border-slate-200 flex items-center justify-between">
              <h3 className="text-base font-semibold text-slate-900">
                处置安全事件 #{activeEvent.id} ({activeEvent.rule_id})
              </h3>
              <button onClick={() => setActiveEvent(null)} className="text-slate-400 hover:text-slate-600">
                <X className="h-5 w-5" />
              </button>
            </div>
            <form onSubmit={submitHandle} className="p-5 space-y-4">
              <div className="p-3 rounded-lg bg-slate-50 border border-slate-200 text-xs font-mono space-y-1">
                <div>
                  命令：<span className="text-indigo-700 font-semibold">{activeEvent.binary}</span>{' '}
                  {activeEvent.target}
                </div>
                <div className="text-slate-500">
                  来源：{activeEvent.source} · 用户：{activeEvent.username} · 终端：{activeEvent.tty_name}
                </div>
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">处置状态</label>
                <select
                  value={handleStatus}
                  onChange={(e) => setHandleStatus(e.target.value)}
                  className="w-full px-3 py-2 rounded-lg border border-slate-300 text-sm bg-white focus:outline-none focus:ring-2 focus:ring-indigo-500"
                >
                  <option value="open">待处置 (open)</option>
                  <option value="acknowledged">已确认 (acknowledged)</option>
                  <option value="resolved">已处置闭环 (resolved)</option>
                  <option value="false_positive">误报忽略 (false_positive)</option>
                </select>
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">核查说明 / 备注</label>
                <textarea
                  rows={3}
                  value={handleNote}
                  onChange={(e) => setHandleNote(e.target.value)}
                  placeholder="填写核实结果、工单编号或处理措施..."
                  className="w-full px-3 py-2 rounded-lg border border-slate-300 text-sm focus:outline-none focus:ring-2 focus:ring-indigo-500"
                />
              </div>

              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setActiveEvent(null)}
                  className="px-4 py-2 rounded-lg text-sm font-medium text-slate-700 hover:bg-slate-100"
                >
                  取消
                </button>
                <button
                  type="submit"
                  disabled={saving}
                  className="px-4 py-2 rounded-lg text-sm font-medium bg-indigo-600 hover:bg-indigo-700 text-white disabled:opacity-50"
                >
                  {saving ? '保存中...' : '保存处置记录'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  )
}
