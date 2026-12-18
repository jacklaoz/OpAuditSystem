import { useCallback, useEffect, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import {
  ChevronLeft,
  ChevronRight,
  Download,
  FolderSync,
  Play,
  Search,
  ShieldAlert,
  Trash2,
} from 'lucide-react'
import { api } from '../api'
import { AsciinemaModal } from '../components/AsciinemaModal'
import { useAuth } from '../context/AuthContext'
import type { Agent, TTYSession } from '../types'
import { formatBytes, formatDateTime, formatDuration } from '../utils/format'

export function SessionsPage() {
  const { isAdmin } = useAuth()
  const [searchParams, setSearchParams] = useSearchParams()

  const [items, setItems] = useState<TTYSession[]>([])
  const [total, setTotal] = useState(0)
  const [page, setPage] = useState(1)
  const pageSize = 15
  const [loading, setLoading] = useState(false)

  // Search filters
  const [agents, setAgents] = useState<Agent[]>([])
  const [agentId, setAgentId] = useState(searchParams.get('agent_id') || '')
  const [q, setQ] = useState('')
  const [status, setStatus] = useState('')
  const [hasAlerts, setHasAlerts] = useState(false)
  const [fromDate, setFromDate] = useState('')
  const [toDate, setToDate] = useState('')

  useEffect(() => {
    api.listAgents().then((res) => setAgents(res.items || [])).catch(() => {})
  }, [])

  // Playback modal state
  const [playId, setPlayId] = useState<number | null>(null)
  const [playSeek, setPlaySeek] = useState<number>(0)

  const [toast, setToast] = useState('')

  useEffect(() => {
    const p = searchParams.get('play')
    const t = searchParams.get('t')
    if (p) {
      const id = Number(p)
      if (!Number.isNaN(id) && id > 0) {
        setPlayId(id)
        setPlaySeek(t ? Number(t) || 0 : 0)
      }
    }
  }, [searchParams])

  const closePlayer = () => {
    setPlayId(null)
    setPlaySeek(0)
    if (searchParams.has('play')) {
      searchParams.delete('play')
      searchParams.delete('t')
      setSearchParams(searchParams, { replace: true })
    }
  }

  const fetchList = useCallback(async () => {
    setLoading(true)
    try {
      const res = await api.listSessions({
        q,
        agent_id: agentId,
        status,
        has_alerts: hasAlerts ? '1' : '',
        from: fromDate,
        to: toDate,
        page,
        page_size: pageSize,
      })
      setItems(res.items || [])
      setTotal(res.total || 0)
    } finally {
      setLoading(false)
    }
  }, [q, agentId, status, hasAlerts, fromDate, toDate, page])

  useEffect(() => {
    fetchList()
  }, [fetchList])

  const handleResync = async () => {
    try {
      const res = await api.resyncSessions()
      setToast(`同步完成：新增 ${res.added} 条，更新 ${res.updated} 条`)
      setTimeout(() => setToast(''), 3000)
      fetchList()
    } catch (err) {
      alert(err instanceof Error ? err.message : '同步失败')
    }
  }

  const handleDelete = async (sess: TTYSession) => {
    if (!confirm(`确定删除终端录像 "${sess.file_name}" 吗？磁盘文件将被一并清除，但安全审计日志保留。`)) {
      return
    }
    try {
      await api.deleteSession(sess.id)
      setToast(`已删除录像 ${sess.file_name}`)
      setTimeout(() => setToast(''), 3000)
      fetchList()
    } catch (err) {
      alert(err instanceof Error ? err.message : '删除失败')
    }
  }

  const totalPages = Math.max(1, Math.ceil(total / pageSize))

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold text-slate-900">终端操作录像库</h1>
          <p className="text-xs text-slate-500 mt-0.5">
            支持 asciinema v2 在线高保真回放、安全事件时间轴跳转及录像全文关键词检索
          </p>
        </div>
        <div className="flex items-center gap-2">
          {toast && (
            <span className="px-3 py-1.5 rounded-lg bg-emerald-50 border border-emerald-200 text-xs text-emerald-700 font-medium">
              {toast}
            </span>
          )}
          {isAdmin && (
            <button
              onClick={handleResync}
              className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs font-medium bg-white border border-slate-200 hover:bg-slate-50 text-slate-700 shadow-sm"
            >
              <FolderSync className="h-3.5 w-3.5 text-indigo-600" />
              扫描磁盘录像
            </button>
          )}
        </div>
      </div>

      {/* Filter Bar */}
      <div className="bg-white rounded-xl border border-slate-200 p-4 shadow-sm">
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-7 gap-3">
          <div className="lg:col-span-2 relative">
            <Search className="h-4 w-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={q}
              onChange={(e) => {
                setQ(e.target.value)
                setPage(1)
              }}
              placeholder="搜索用户名 / 终端 / 文件名 / 主机名..."
              className="w-full pl-9 pr-3 py-2 rounded-lg border border-slate-200 text-xs focus:outline-none focus:ring-2 focus:ring-indigo-500"
            />
          </div>

          <select
            value={agentId}
            onChange={(e) => {
              setAgentId(e.target.value)
              setPage(1)
            }}
            className="px-3 py-2 rounded-lg border border-slate-200 text-xs bg-white focus:outline-none focus:ring-2 focus:ring-indigo-500"
          >
            <option value="">全部主机节点</option>
            {agents.map((ag) => (
              <option key={ag.agent_id} value={ag.agent_id}>
                {ag.hostname} ({ag.ip || ag.agent_id})
              </option>
            ))}
          </select>

          <select
            value={status}
            onChange={(e) => {
              setStatus(e.target.value)
              setPage(1)
            }}
            className="px-3 py-2 rounded-lg border border-slate-200 text-xs bg-white focus:outline-none focus:ring-2 focus:ring-indigo-500"
          >
            <option value="">全部状态</option>
            <option value="active">录制中 (active)</option>
            <option value="archived">已归档 (archived)</option>
          </select>

          <input
            type="date"
            value={fromDate}
            onChange={(e) => {
              setFromDate(e.target.value)
              setPage(1)
            }}
            className="px-3 py-2 rounded-lg border border-slate-200 text-xs focus:outline-none focus:ring-2 focus:ring-indigo-500"
          />

          <input
            type="date"
            value={toDate}
            onChange={(e) => {
              setToDate(e.target.value)
              setPage(1)
            }}
            className="px-3 py-2 rounded-lg border border-slate-200 text-xs focus:outline-none focus:ring-2 focus:ring-indigo-500"
          />

          <label className="inline-flex items-center gap-2 px-3 py-2 rounded-lg border border-slate-200 bg-slate-50 text-xs font-medium text-slate-700 cursor-pointer select-none">
            <input
              type="checkbox"
              checked={hasAlerts}
              onChange={(e) => {
                setHasAlerts(e.target.checked)
                setPage(1)
              }}
              className="rounded border-slate-300 text-indigo-600 focus:ring-indigo-500"
            />
            仅看含阻断/告警
          </label>
        </div>
      </div>

      {/* Table */}
      <div className="bg-white rounded-xl border border-slate-200 shadow-sm overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="bg-slate-50 text-[11px] uppercase text-slate-500 border-b border-slate-200">
                <th className="py-3 px-4 font-semibold">主机 / 操作者</th>
                <th className="py-3 px-4 font-semibold">终端与命名空间</th>
                <th className="py-3 px-4 font-semibold">开始时间</th>
                <th className="py-3 px-4 font-semibold">时长 / 大小</th>
                <th className="py-3 px-4 font-semibold">安全风险标记</th>
                <th className="py-3 px-4 font-semibold">状态</th>
                <th className="py-3 px-4 font-semibold text-right">操作</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 text-xs">
              {loading && items.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-12 text-center text-slate-400">
                    正在加载终端录像列表...
                  </td>
                </tr>
              ) : items.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-12 text-center text-slate-400">
                    暂无匹配的终端录像记录
                  </td>
                </tr>
              ) : (
                items.map((sess) => (
                  <tr key={sess.id} className="hover:bg-slate-50/80">
                    <td className="py-3 px-4">
                      <div className="flex items-center gap-1.5">
                        <span className="px-1.5 py-0.5 rounded bg-slate-100 border border-slate-200 font-mono text-[10px] font-semibold text-slate-700">
                          {sess.hostname || 'local'}
                        </span>
                        <span className="font-semibold text-slate-900">{sess.username}</span>
                        <span className="font-mono text-[11px] font-normal text-slate-400">
                          (uid={sess.login_uid})
                        </span>
                      </div>
                      <div className="font-mono text-[11px] text-slate-500 truncate max-w-xs mt-0.5" title={sess.file_name}>
                        {sess.file_name}
                      </div>
                    </td>
                    <td className="py-3 px-4 whitespace-nowrap font-mono">
                      <div className="text-slate-800">{sess.tty_name}</div>
                      <div className="text-[11px] text-slate-400">mnt_ns={sess.mnt_ns_inum}</div>
                    </td>
                    <td className="py-3 px-4 whitespace-nowrap font-mono text-slate-600">
                      {formatDateTime(sess.started_at)}
                    </td>
                    <td className="py-3 px-4 whitespace-nowrap font-mono">
                      <div className="text-slate-800">{formatDuration(sess.duration_sec)}</div>
                      <div className="text-[11px] text-slate-400 flex items-center gap-1.5">
                        <span>{formatBytes(sess.file_size)}</span>
                        {sess.storage_backend === 's3' && (
                          <span className="px-1.5 py-0.5 rounded bg-sky-50 text-sky-700 border border-sky-200 text-[10px] font-semibold">
                            S3
                          </span>
                        )}
                      </div>
                    </td>
                    <td className="py-3 px-4 whitespace-nowrap">
                      <div className="flex items-center gap-1.5">
                        {sess.blocked_count > 0 && (
                          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-rose-50 text-rose-700 border border-rose-200 font-semibold text-[11px]">
                            <ShieldAlert className="h-3 w-3" />
                            阻断 {sess.blocked_count}
                          </span>
                        )}
                        {sess.alert_count > 0 && (
                          <span className="px-2 py-0.5 rounded bg-amber-50 text-amber-700 border border-amber-200 font-semibold text-[11px]">
                            告警 {sess.alert_count}
                          </span>
                        )}
                        {sess.blocked_count === 0 && sess.alert_count === 0 && (
                          <span className="text-slate-400">正常会话</span>
                        )}
                      </div>
                    </td>
                    <td className="py-3 px-4 whitespace-nowrap">
                      {sess.status === 'active' ? (
                        <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-emerald-50 text-emerald-700 border border-emerald-200 text-[11px] font-medium">
                          <span className="h-1.5 w-1.5 rounded-full bg-emerald-500 animate-pulse" />
                          录制中
                        </span>
                      ) : (
                        <span className="px-2 py-0.5 rounded-full bg-slate-100 text-slate-600 border border-slate-200 text-[11px] font-medium">
                          已归档
                        </span>
                      )}
                    </td>
                    <td className="py-3 px-4 text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-1.5">
                        <button
                          onClick={() => {
                            setPlayId(sess.id)
                            setPlaySeek(0)
                          }}
                          className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white text-xs font-medium shadow-sm"
                        >
                          <Play className="h-3 w-3 fill-current" />
                          回放
                        </button>
                        <button
                          onClick={() => api.downloadSessionCast(sess.id, sess.file_name)}
                          className="p-1.5 rounded-lg border border-slate-200 hover:bg-slate-100 text-slate-600"
                          title="下载 .cast.gz"
                        >
                          <Download className="h-3.5 w-3.5" />
                        </button>
                        {isAdmin && (
                          <button
                            onClick={() => handleDelete(sess)}
                            className="p-1.5 rounded-lg border border-slate-200 hover:bg-rose-50 hover:border-rose-200 text-slate-500 hover:text-rose-600"
                            title="删除录像（仅管理员）"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        {/* Pagination */}
        <div className="px-4 py-3 border-t border-slate-200 bg-slate-50/70 flex items-center justify-between text-xs text-slate-600">
          <span>
            共 <strong>{total}</strong> 条录像 · 第 {page} / {totalPages} 页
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

      {playId !== null && (
        <AsciinemaModal sessionId={playId} initialSeek={playSeek} onClose={closePlayer} />
      )}
    </div>
  )
}
