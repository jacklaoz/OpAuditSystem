import React, { useCallback, useEffect, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import {
  Check,
  Copy,
  Edit3,
  Eye,
  EyeOff,
  Film,
  Plus,
  RefreshCw,
  RotateCw,
  Search,
  Server,
  Shield,
  ShieldAlert,
  Trash2,
  X,
} from 'lucide-react'
import { api } from '../api'
import { useAuth } from '../context/AuthContext'
import type { Agent, AgentsResponse, EnrollInfo } from '../types'
import { formatDateTime } from '../utils/format'

export function AgentsPage() {
  const { isAdmin } = useAuth()
  const navigate = useNavigate()

  const [data, setData] = useState<AgentsResponse | null>(null)
  const [loading, setLoading] = useState(true)
  const [q, setQ] = useState('')
  const [group, setGroup] = useState('')
  const [status, setStatus] = useState('')

  // Admin Enroll Modal
  const [enrollOpen, setEnrollOpen] = useState(false)
  const [enrollInfo, setEnrollInfo] = useState<EnrollInfo | null>(null)
  const [showToken, setShowToken] = useState(false)
  const [copied, setCopied] = useState(false)

  // Admin Edit Node Modal
  const [editing, setEditing] = useState<Agent | null>(null)
  const [editGroup, setEditGroup] = useState('')
  const [editDisabled, setEditDisabled] = useState(false)
  const [saving, setSaving] = useState(false)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const res = await api.listAgents({ q, group, status })
      setData(res)
    } finally {
      setLoading(false)
    }
  }, [q, group, status])

  useEffect(() => {
    load()
  }, [load])

  const openEnrollModal = async () => {
    setEnrollOpen(true)
    setShowToken(false)
    setCopied(false)
    try {
      const info = await api.getEnrollInfo()
      setEnrollInfo(info)
    } catch (err) {
      alert(err instanceof Error ? err.message : '获取接入信息失败')
    }
  }

  const handleRotateEnroll = async () => {
    if (!confirm('轮换集群注册密钥后，新接入节点需使用新密钥（已在线节点不受影响）。确定轮换？')) return
    try {
      await api.rotateEnrollToken()
      const info = await api.getEnrollInfo()
      setEnrollInfo(info)
    } catch (err) {
      alert(err instanceof Error ? err.message : '轮换失败')
    }
  }

  const copyCommand = async () => {
    if (!enrollInfo) return
    await navigator.clipboard.writeText(enrollInfo.install_cmd)
    setCopied(true)
    setTimeout(() => setCopied(false), 2000)
  }

  const openEdit = (ag: Agent) => {
    setEditing(ag)
    setEditGroup(ag.group_name || 'default')
    setEditDisabled(ag.status === 'disabled')
  }

  const handleSaveEdit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!editing) return
    setSaving(true)
    try {
      await api.updateAgent(editing.id, {
        group_name: editGroup,
        disabled: editDisabled,
      })
      setEditing(null)
      load()
    } catch (err) {
      alert(err instanceof Error ? err.message : '更新失败')
    } finally {
      setSaving(false)
    }
  }

  const handleDelete = async (ag: Agent) => {
    if (!confirm(`确定移除主机节点 "${ag.hostname}" (${ag.agent_id}) 吗？历史录像与审计日志将保留。`)) return
    try {
      await api.deleteAgent(ag.id)
      load()
    } catch (err) {
      alert(err instanceof Error ? err.message : '移除失败')
    }
  }

  const summary = data?.summary
  const desiredVer = data?.desired_rules_version ?? 0

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold text-slate-900">多机 Agent 节点管理</h1>
          <p className="text-xs text-slate-500 mt-0.5">
            集中监控全集群主机在线态、BPF LSM 同步防护能力与策略版本下发进度（Agent 主动出向上报，无需开放节点端口）
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            onClick={load}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs font-medium bg-white border border-slate-200 hover:bg-slate-50 text-slate-700 shadow-sm"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
            刷新
          </button>
          {isAdmin && (
            <button
              onClick={openEnrollModal}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-semibold bg-indigo-600 hover:bg-indigo-700 text-white shadow-sm"
            >
              <Plus className="h-4 w-4" />
              接入新主机
            </button>
          )}
        </div>
      </div>

      {/* Fleet Summary Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-5 gap-3">
        <div className="bg-white rounded-xl border border-slate-200 p-4 shadow-sm">
          <div className="text-[11px] text-slate-500">已接入节点</div>
          <div className="text-2xl font-bold text-slate-900 mt-1">{summary?.total ?? 0}</div>
        </div>
        <div className="bg-white rounded-xl border border-emerald-200 p-4 shadow-sm">
          <div className="text-[11px] text-emerald-700">在线节点</div>
          <div className="text-2xl font-bold text-emerald-700 mt-1">{summary?.online ?? 0}</div>
        </div>
        <div className="bg-white rounded-xl border border-slate-200 p-4 shadow-sm">
          <div className="text-[11px] text-slate-500">离线 / 禁用</div>
          <div className="text-2xl font-bold text-slate-700 mt-1">
            {summary?.offline ?? 0} <span className="text-xs font-normal text-rose-500">/ {summary?.disabled ?? 0}</span>
          </div>
        </div>
        <div className="bg-white rounded-xl border border-indigo-200 p-4 shadow-sm">
          <div className="text-[11px] text-indigo-700">BPF LSM 激活节点</div>
          <div className="text-2xl font-bold text-indigo-700 mt-1">{summary?.lsm_active ?? 0}</div>
        </div>
        <div className="bg-white rounded-xl border border-slate-200 p-4 shadow-sm">
          <div className="text-[11px] text-slate-500">策略已同步 (最新 v{desiredVer})</div>
          <div className="text-2xl font-bold text-slate-900 mt-1">
            {summary?.synced ?? 0} <span className="text-xs font-normal text-slate-400">/ {summary?.total ?? 0}</span>
          </div>
        </div>
      </div>

      {/* Filters */}
      <div className="bg-white rounded-xl border border-slate-200 p-4 shadow-sm">
        <div className="grid grid-cols-1 sm:grid-cols-4 gap-3">
          <div className="sm:col-span-2 relative">
            <Search className="h-4 w-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={q}
              onChange={(e) => setQ(e.target.value)}
              placeholder="搜索主机名 / IP / AgentID / 内核版本..."
              className="w-full pl-9 pr-3 py-2 rounded-lg border border-slate-200 text-xs focus:outline-none focus:ring-2 focus:ring-indigo-500"
            />
          </div>
          <select
            value={group}
            onChange={(e) => setGroup(e.target.value)}
            className="px-3 py-2 rounded-lg border border-slate-200 text-xs bg-white"
          >
            <option value="">全部分组</option>
            {(data?.groups || []).map((g) => (
              <option key={g} value={g}>
                分组：{g}
              </option>
            ))}
          </select>
          <select
            value={status}
            onChange={(e) => setStatus(e.target.value)}
            className="px-3 py-2 rounded-lg border border-slate-200 text-xs bg-white"
          >
            <option value="">全部状态</option>
            <option value="online">在线 (online)</option>
            <option value="offline">离线 (offline)</option>
            <option value="disabled">已禁用 (disabled)</option>
          </select>
        </div>
      </div>

      {/* Fleet Table */}
      <div className="bg-white rounded-xl border border-slate-200 shadow-sm overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="bg-slate-50 text-[11px] uppercase text-slate-500 border-b border-slate-200">
                <th className="py-3 px-4 font-semibold">主机 / IP / AgentID</th>
                <th className="py-3 px-4 font-semibold">分组</th>
                <th className="py-3 px-4 font-semibold">系统与内核</th>
                <th className="py-3 px-4 font-semibold">防护模式</th>
                <th className="py-3 px-4 font-semibold">策略同步</th>
                <th className="py-3 px-4 font-semibold">活跃会话 / 缓存</th>
                <th className="py-3 px-4 font-semibold">在线状态 / 心跳</th>
                <th className="py-3 px-4 font-semibold text-right">操作</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {loading && !data ? (
                <tr>
                  <td colSpan={8} className="py-12 text-center text-slate-400">
                    正在加载节点列表...
                  </td>
                </tr>
              ) : (data?.items || []).length === 0 ? (
                <tr>
                  <td colSpan={8} className="py-12 text-center text-slate-400">
                    暂无已接入主机节点，管理员可点击右上角「接入新主机」获取部署命令
                  </td>
                </tr>
              ) : (
                data!.items.map((ag) => {
                  const hookCount = ag.attached_hooks
                    ? ag.attached_hooks.split(',').filter(Boolean).length
                    : 0
                  const isSynced = desiredVer === 0 || ag.rules_version >= desiredVer
                  return (
                    <tr key={ag.id} className="hover:bg-slate-50/80">
                      <td className="py-3 px-4">
                        <div className="flex items-center gap-2">
                          <Server className="h-4 w-4 text-slate-400 shrink-0" />
                          <div>
                            <div className="font-semibold text-slate-900">
                              {ag.hostname}{' '}
                              <span className="font-mono text-[11px] font-normal text-slate-500">
                                {ag.ip}
                              </span>
                            </div>
                            <div className="font-mono text-[11px] text-slate-400">{ag.agent_id}</div>
                          </div>
                        </div>
                      </td>
                      <td className="py-3 px-4 whitespace-nowrap">
                        <span className="px-2 py-0.5 rounded bg-slate-100 border border-slate-200 font-mono text-[11px] text-slate-700">
                          {ag.group_name || 'default'}
                        </span>
                      </td>
                      <td className="py-3 px-4">
                        <div className="text-slate-700 truncate max-w-[180px]" title={ag.os_info}>
                          {ag.os_info || '-'}
                        </div>
                        <div className="font-mono text-[11px] text-slate-400">
                          {ag.kernel_version || '-'} ({ag.arch || '-'})
                        </div>
                      </td>
                      <td className="py-3 px-4 whitespace-nowrap">
                        {ag.lsm_exec_active ? (
                          <div>
                            <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-emerald-50 text-emerald-700 border border-emerald-200 text-[11px] font-semibold">
                              <Shield className="h-3 w-3" />
                              BPF LSM (-EPERM)
                            </span>
                            <div className="text-[10px] text-slate-400 mt-0.5 font-mono">
                              {hookCount} hooks · {ag.lsm_scope || 'login_or_tty'}
                            </div>
                          </div>
                        ) : (ag.lsm_mode || '').startsWith('freebsd_auditpipe') ? (
                          <div>
                            <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-sky-50 text-sky-700 border border-sky-200 text-[11px] font-semibold">
                              <Shield className="h-3 w-3" />
                              FreeBSD OpenBSM + snp
                            </span>
                            <div className="text-[10px] text-slate-400 mt-0.5 font-mono">
                              {hookCount} hooks · {ag.lsm_mode}
                            </div>
                          </div>
                        ) : (ag.lsm_mode || '').startsWith('bsd_') ? (
                          <div>
                            <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-violet-50 text-violet-700 border border-violet-200 text-[11px] font-semibold">
                              <Shield className="h-3 w-3" />
                              BSD PTY Guard + Tunnel
                            </span>
                            <div className="text-[10px] text-slate-400 mt-0.5 font-mono">
                              {hookCount} hooks · ForceCommand
                            </div>
                          </div>
                        ) : (
                          <div>
                            <span className="px-2 py-0.5 rounded bg-amber-50 text-amber-700 border border-amber-200 text-[11px] font-semibold">
                              Tracepoint (SIGKILL)
                            </span>
                            <div className="text-[10px] text-slate-400 mt-0.5 font-mono">
                              {hookCount} hooks
                            </div>
                          </div>
                        )}
                      </td>
                      <td className="py-3 px-4 whitespace-nowrap">
                        <span
                          className={`px-2 py-0.5 rounded font-mono text-[11px] font-semibold ${
                            isSynced
                              ? 'bg-emerald-50 text-emerald-700 border border-emerald-200'
                              : 'bg-amber-50 text-amber-700 border border-amber-200'
                          }`}
                        >
                          v{ag.rules_version} / v{desiredVer}
                        </span>
                        {ag.rules_error && (
                          <div className="text-[10px] text-rose-600 truncate max-w-[140px] mt-0.5" title={ag.rules_error}>
                            {ag.rules_error}
                          </div>
                        )}
                      </td>
                      <td className="py-3 px-4 font-mono whitespace-nowrap">
                        <div className="text-slate-800">会话 {ag.active_sessions}</div>
                        <div className={`text-[11px] ${ag.pending_spool > 0 ? 'text-amber-600 font-semibold' : 'text-slate-400'}`}>
                          积压 {ag.pending_spool}
                        </div>
                      </td>
                      <td className="py-3 px-4 whitespace-nowrap">
                        {ag.status === 'online' ? (
                          <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full bg-emerald-50 text-emerald-700 border border-emerald-200 text-[11px] font-medium">
                            <span className="h-1.5 w-1.5 rounded-full bg-emerald-500 animate-pulse" />
                            在线
                          </span>
                        ) : ag.status === 'disabled' ? (
                          <span className="px-2 py-0.5 rounded-full bg-rose-50 text-rose-700 border border-rose-200 text-[11px] font-medium">
                            已禁用
                          </span>
                        ) : (
                          <span className="px-2 py-0.5 rounded-full bg-slate-100 text-slate-500 border border-slate-200 text-[11px] font-medium">
                            离线
                          </span>
                        )}
                        <div className="font-mono text-[10px] text-slate-400 mt-0.5">
                          {formatDateTime(ag.last_heartbeat_at)}
                        </div>
                      </td>
                      <td className="py-3 px-4 text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-1">
                          <button
                            onClick={() => navigate(`/sessions?agent_id=${encodeURIComponent(ag.agent_id)}`)}
                            className="p-1.5 rounded-md border border-slate-200 hover:bg-indigo-50 hover:border-indigo-200 text-slate-600 hover:text-indigo-700"
                            title="查看该主机录像"
                          >
                            <Film className="h-3.5 w-3.5" />
                          </button>
                          <button
                            onClick={() => navigate(`/events?agent_id=${encodeURIComponent(ag.agent_id)}`)}
                            className="p-1.5 rounded-md border border-slate-200 hover:bg-rose-50 hover:border-rose-200 text-slate-600 hover:text-rose-700"
                            title="查看该主机审计日志"
                          >
                            <ShieldAlert className="h-3.5 w-3.5" />
                          </button>
                          {isAdmin && (
                            <>
                              <button
                                onClick={() => openEdit(ag)}
                                className="p-1.5 rounded-md border border-slate-200 hover:bg-slate-100 text-slate-600"
                                title="分组 / 启停管理"
                              >
                                <Edit3 className="h-3.5 w-3.5" />
                              </button>
                              <button
                                onClick={() => handleDelete(ag)}
                                className="p-1.5 rounded-md border border-slate-200 hover:bg-rose-50 hover:border-rose-200 text-slate-500 hover:text-rose-600"
                                title="移除节点"
                              >
                                <Trash2 className="h-3.5 w-3.5" />
                              </button>
                            </>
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
      </div>

      {/* Enroll New Host Modal (Admin) */}
      {enrollOpen && (
        <div className="fixed inset-0 z-50 bg-slate-900/60 flex items-center justify-center p-4">
          <div className="bg-white rounded-xl shadow-2xl w-full max-w-2xl border border-slate-200 overflow-hidden">
            <div className="px-5 py-4 border-b border-slate-200 flex items-center justify-between">
              <h3 className="text-base font-semibold text-slate-900">接入新的被管主机 Agent</h3>
              <button onClick={() => setEnrollOpen(false)} className="text-slate-400 hover:text-slate-600">
                <X className="h-5 w-5" />
              </button>
            </div>
            <div className="p-5 space-y-4 text-xs">
              <p className="text-slate-600 leading-relaxed">
                在目标 Linux 5.10+ 主机上分发 <code className="font-mono bg-slate-100 px-1.5 py-0.5 rounded">op-audit</code>{' '}
                与 <code className="font-mono bg-slate-100 px-1.5 py-0.5 rounded">rules.yaml</code> 后执行下方命令。Agent 将主动向中心注册、换取节点专属凭证、批量上报高危事件与归档录像，并自动同步中心最新策略至内核。
              </p>

              <div>
                <div className="flex items-center justify-between mb-1.5">
                  <span className="font-medium text-slate-700">集群注册密钥 (Enrollment Token)</span>
                  <div className="flex items-center gap-2">
                    <button
                      onClick={() => setShowToken((v) => !v)}
                      className="inline-flex items-center gap-1 text-slate-500 hover:text-slate-700"
                    >
                      {showToken ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
                      {showToken ? '隐藏' : '显示'}
                    </button>
                    <button
                      onClick={handleRotateEnroll}
                      className="inline-flex items-center gap-1 text-amber-700 hover:text-amber-800 font-medium"
                    >
                      <RotateCw className="h-3.5 w-3.5" />
                      轮换密钥
                    </button>
                  </div>
                </div>
                <div className="px-3 py-2 rounded-lg bg-slate-50 border border-slate-200 font-mono text-slate-800 break-all">
                  {enrollInfo
                    ? showToken
                      ? enrollInfo.enroll_token
                      : `${enrollInfo.enroll_token.slice(0, 16)}••••••••••••••••••••`
                    : '加载中...'}
                </div>
              </div>

              <div>
                <div className="flex items-center justify-between mb-1.5">
                  <span className="font-medium text-slate-700">Agent 一键启动命令</span>
                  <button
                    onClick={copyCommand}
                    className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-indigo-50 hover:bg-indigo-100 text-indigo-700 font-medium"
                  >
                    {copied ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                    {copied ? '已复制' : '复制命令'}
                  </button>
                </div>
                <pre className="p-3.5 rounded-lg bg-slate-950 text-emerald-300 font-mono text-xs overflow-x-auto whitespace-pre-wrap break-all">
                  {enrollInfo?.install_cmd || '正在生成...'}
                </pre>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Edit Node Modal (Admin) */}
      {editing && (
        <div className="fixed inset-0 z-50 bg-slate-900/60 flex items-center justify-center p-4">
          <div className="bg-white rounded-xl shadow-2xl w-full max-w-md border border-slate-200 overflow-hidden">
            <div className="px-5 py-4 border-b border-slate-200 flex items-center justify-between">
              <h3 className="text-base font-semibold text-slate-900">管理节点：{editing.hostname}</h3>
              <button onClick={() => setEditing(null)} className="text-slate-400 hover:text-slate-600">
                <X className="h-5 w-5" />
              </button>
            </div>
            <form onSubmit={handleSaveEdit} className="p-5 space-y-4">
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">业务分组名称</label>
                <input
                  type="text"
                  required
                  value={editGroup}
                  onChange={(e) => setEditGroup(e.target.value)}
                  className="w-full px-3 py-2 rounded-lg border border-slate-300 text-sm focus:outline-none focus:ring-2 focus:ring-indigo-500"
                />
              </div>
              <label className="flex items-center gap-2 text-xs font-medium text-slate-700 cursor-pointer">
                <input
                  type="checkbox"
                  checked={editDisabled}
                  onChange={(e) => setEditDisabled(e.target.checked)}
                  className="rounded border-slate-300 text-rose-600"
                />
                禁用该节点（禁用后将立即吊销该节点凭证并拒绝其上报）
              </label>
              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setEditing(null)}
                  className="px-4 py-2 rounded-lg text-sm font-medium text-slate-700 hover:bg-slate-100"
                >
                  取消
                </button>
                <button
                  type="submit"
                  disabled={saving}
                  className="px-4 py-2 rounded-lg text-sm font-medium bg-indigo-600 hover:bg-indigo-700 text-white disabled:opacity-50"
                >
                  {saving ? '保存中...' : '保存'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  )
}
