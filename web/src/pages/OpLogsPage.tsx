import { useCallback, useEffect, useState } from 'react'
import { ChevronLeft, ChevronRight, Search } from 'lucide-react'
import { api } from '../api'
import { useAuth } from '../context/AuthContext'
import type { OperationLog } from '../types'
import { formatDateTime } from '../utils/format'

export function OpLogsPage() {
  const { isAdmin } = useAuth()
  const [items, setItems] = useState<OperationLog[]>([])
  const [total, setTotal] = useState(0)
  const [page, setPage] = useState(1)
  const pageSize = 20
  const [loading, setLoading] = useState(false)

  const [q, setQ] = useState('')
  const [action, setAction] = useState('')
  const [status, setStatus] = useState('')

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const res = await api.listOpLogs({ q, action, status, page, page_size: pageSize })
      setItems(res.items || [])
      setTotal(res.total || 0)
    } finally {
      setLoading(false)
    }
  }, [q, action, status, page])

  useEffect(() => {
    load()
  }, [load])

  const totalPages = Math.max(1, Math.ceil(total / pageSize))

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-bold text-slate-900">后台管理操作审计日志</h1>
        <p className="text-xs text-slate-500 mt-0.5">
          {isAdmin
            ? '记录全系统登录、策略热更新、账号变更、录像删除与事件处置全链路审计（管理员全局视图）'
            : '展示当前登录账号的个人登录、改密与日志导出记录（普通查看用户视图）'}
        </p>
      </div>

      <div className="bg-white rounded-xl border border-slate-200 p-4 shadow-sm">
        <div className="grid grid-cols-1 sm:grid-cols-4 gap-3">
          <div className="sm:col-span-2 relative">
            <Search className="h-4 w-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={q}
              onChange={(e) => {
                setQ(e.target.value)
                setPage(1)
              }}
              placeholder="搜索操作人 / 资源 / 详情 / 客户端 IP..."
              className="w-full pl-9 pr-3 py-2 rounded-lg border border-slate-200 text-xs focus:outline-none focus:ring-2 focus:ring-indigo-500"
            />
          </div>
          <select
            value={action}
            onChange={(e) => {
              setAction(e.target.value)
              setPage(1)
            }}
            className="px-3 py-2 rounded-lg border border-slate-200 text-xs bg-white"
          >
            <option value="">全部操作类型</option>
            <option value="LOGIN">登录 (LOGIN)</option>
            <option value="LOGIN_FAILED">登录失败 (LOGIN_FAILED)</option>
            <option value="CHANGE_PASSWORD">修改密码</option>
            <option value="RULE_UPDATE">策略热更新</option>
            <option value="EVENT_HANDLE">事件处置</option>
            <option value="EVENT_EXPORT">日志导出</option>
            <option value="SESSION_DELETE">删除录像</option>
            <option value="USER_CREATE">创建用户</option>
            <option value="USER_UPDATE">更新用户</option>
            <option value="USER_DELETE">删除用户</option>
          </select>
          <select
            value={status}
            onChange={(e) => {
              setStatus(e.target.value)
              setPage(1)
            }}
            className="px-3 py-2 rounded-lg border border-slate-200 text-xs bg-white"
          >
            <option value="">全部结果</option>
            <option value="success">成功</option>
            <option value="failed">失败</option>
          </select>
        </div>
      </div>

      <div className="bg-white rounded-xl border border-slate-200 shadow-sm overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="bg-slate-50 text-[11px] uppercase text-slate-500 border-b border-slate-200">
                <th className="py-3 px-4 font-semibold">时间</th>
                <th className="py-3 px-4 font-semibold">操作人 / 角色</th>
                <th className="py-3 px-4 font-semibold">动作</th>
                <th className="py-3 px-4 font-semibold">资源</th>
                <th className="py-3 px-4 font-semibold">详情</th>
                <th className="py-3 px-4 font-semibold">客户端 IP</th>
                <th className="py-3 px-4 font-semibold">结果</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {loading && items.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-10 text-center text-slate-400">
                    正在加载操作日志...
                  </td>
                </tr>
              ) : items.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-10 text-center text-slate-400">
                    暂无操作日志
                  </td>
                </tr>
              ) : (
                items.map((log) => (
                  <tr key={log.id} className="hover:bg-slate-50/80">
                    <td className="py-3 px-4 font-mono text-slate-600 whitespace-nowrap">
                      {formatDateTime(log.created_at)}
                    </td>
                    <td className="py-3 px-4 whitespace-nowrap">
                      <span className="font-semibold text-slate-800">{log.username || '-'}</span>
                      {log.role && (
                        <span className="ml-1.5 text-[10px] px-1.5 py-0.5 rounded bg-slate-100 text-slate-600">
                          {log.role}
                        </span>
                      )}
                    </td>
                    <td className="py-3 px-4 font-mono font-medium text-indigo-700 whitespace-nowrap">
                      {log.action}
                    </td>
                    <td className="py-3 px-4 font-mono text-slate-600 max-w-[180px] truncate" title={log.resource}>
                      {log.resource}
                    </td>
                    <td className="py-3 px-4 text-slate-700 max-w-md truncate" title={log.detail}>
                      {log.detail}
                    </td>
                    <td className="py-3 px-4 font-mono text-slate-500 whitespace-nowrap">{log.client_ip}</td>
                    <td className="py-3 px-4 whitespace-nowrap">
                      <span
                        className={`px-2 py-0.5 rounded text-[11px] font-medium ${
                          log.status === 'success'
                            ? 'bg-emerald-50 text-emerald-700 border border-emerald-200'
                            : 'bg-rose-50 text-rose-700 border border-rose-200'
                        }`}
                      >
                        {log.status === 'success' ? '成功' : '失败'}
                      </span>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        <div className="px-4 py-3 border-t border-slate-200 bg-slate-50/70 flex items-center justify-between text-xs text-slate-600">
          <span>
            共 <strong>{total}</strong> 条操作记录 · 第 {page} / {totalPages} 页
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
    </div>
  )
}
