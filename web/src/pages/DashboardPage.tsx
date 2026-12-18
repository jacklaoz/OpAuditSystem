import { useEffect, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import {
  AlertTriangle,
  Cloud,
  Cpu,
  Database,
  Film,
  HardDrive,
  Play,
  RefreshCw,
  ShieldBan,
  ShieldCheck,
  UploadCloud,
} from 'lucide-react'
import { api } from '../api'
import { useAuth } from '../context/AuthContext'
import type { DashboardStats, EngineStatus, StorageStatusResponse } from '../types'
import {
  eventStatusLabel,
  formatBytes,
  formatDateTime,
  severityBadgeClass,
} from '../utils/format'

export function DashboardPage() {
  const navigate = useNavigate()
  const { isAdmin } = useAuth()
  const [stats, setStats] = useState<DashboardStats | null>(null)
  const [engine, setEngine] = useState<EngineStatus | null>(null)
  const [storageInfo, setStorageInfo] = useState<StorageStatusResponse | null>(null)
  const [storageMsg, setStorageMsg] = useState<{ ok: boolean; text: string } | null>(null)
  const [testingStorage, setTestingStorage] = useState(false)
  const [archivingS3, setArchivingS3] = useState(false)
  const [loading, setLoading] = useState(true)

  const load = async () => {
    setLoading(true)
    try {
      const [res, stRes] = await Promise.all([
        api.dashboardStats(),
        api.getStorageStatus().catch(() => null),
      ])
      setStats(res.stats)
      setEngine(res.engine)
      if (stRes) setStorageInfo(stRes)
    } finally {
      setLoading(false)
    }
  }

  const handleTestStorage = async () => {
    setTestingStorage(true)
    setStorageMsg(null)
    try {
      const res = await api.testStorage()
      if (res.ok) {
        setStorageMsg({
          ok: true,
          text: res.s3_enabled ? '数据库连接与 S3/MinIO 读写删探针全部通过' : '数据库连接健康检查通过',
        })
      } else {
        setStorageMsg({
          ok: false,
          text: res.s3_error || res.db_error || '存储连通性校验失败',
        })
      }
    } catch (err) {
      setStorageMsg({ ok: false, text: err instanceof Error ? err.message : '存储检测异常' })
    } finally {
      setTestingStorage(false)
    }
  }

  const handleArchivePending = async () => {
    setArchivingS3(true)
    setStorageMsg(null)
    try {
      const res = await api.archivePendingRecordings()
      setStorageMsg({
        ok: true,
        text: `已提交存量录像归档队列：TTY ${res.tty_queued} 条、SSH ${res.ssh_queued} 条`,
      })
      window.setTimeout(load, 1500)
    } catch (err) {
      setStorageMsg({ ok: false, text: err instanceof Error ? err.message : '归档失败' })
    } finally {
      setArchivingS3(false)
    }
  }

  useEffect(() => {
    load()
  }, [])

  if (loading && !stats) {
    return <div className="py-20 text-center text-sm text-slate-500">正在加载安全总览数据...</div>
  }

  const maxTrend = Math.max(
    1,
    ...(stats?.trend_7d || []).map((d) => Math.max(d.blocked + d.alert, d.sessions))
  )

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold text-slate-900">安全审计总览</h1>
          <p className="text-xs text-slate-500 mt-0.5">
            实时汇聚内核态终端录像、高危命令阻断与 BPF LSM VFS 防护态势
          </p>
        </div>
        <button
          onClick={load}
          className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs font-medium bg-white border border-slate-200 hover:bg-slate-50 text-slate-700 shadow-sm"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
          刷新数据
        </button>
      </div>

      {/* KPI Grid */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <div className="bg-white rounded-xl border border-slate-200 p-5 shadow-sm">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-slate-500">累计阻断事件 (BLOCKED)</span>
            <div className="h-9 w-9 rounded-lg bg-rose-50 text-rose-600 flex items-center justify-center">
              <ShieldBan className="h-5 w-5" />
            </div>
          </div>
          <div className="mt-3 flex items-baseline gap-2">
            <span className="text-3xl font-bold text-slate-900">{stats?.total_blocked ?? 0}</span>
            <span className="text-xs text-rose-600 font-medium">
              严重 {stats?.critical_events ?? 0}
            </span>
          </div>
          <div className="mt-2 text-xs text-slate-400">待处置事件：{stats?.open_events ?? 0} 条</div>
        </div>

        <div className="bg-white rounded-xl border border-slate-200 p-5 shadow-sm">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-slate-500">高危告警审计 (ALERT)</span>
            <div className="h-9 w-9 rounded-lg bg-amber-50 text-amber-600 flex items-center justify-center">
              <AlertTriangle className="h-5 w-5" />
            </div>
          </div>
          <div className="mt-3 flex items-baseline gap-2">
            <span className="text-3xl font-bold text-slate-900">{stats?.total_alerts ?? 0}</span>
            <span className="text-xs text-slate-500">条审计记录</span>
          </div>
          <div className="mt-2 text-xs text-slate-400">支持导出 CSV / JSON 合规留存</div>
        </div>

        <div className="bg-white rounded-xl border border-slate-200 p-5 shadow-sm">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-slate-500">终端操作录像</span>
            <div className="h-9 w-9 rounded-lg bg-indigo-50 text-indigo-600 flex items-center justify-center">
              <Film className="h-5 w-5" />
            </div>
          </div>
          <div className="mt-3 flex items-baseline gap-2">
            <span className="text-3xl font-bold text-slate-900">{stats?.total_sessions ?? 0}</span>
            <span className="text-xs text-emerald-600 font-medium">
              活跃 {stats?.active_sessions ?? 0}
            </span>
          </div>
          <div className="mt-2 text-xs text-slate-400 flex items-center gap-1">
            <HardDrive className="h-3.5 w-3.5" />
            录像总占用：{formatBytes(stats?.total_storage_size ?? 0)}
          </div>
        </div>

        <div className="bg-white rounded-xl border border-slate-200 p-5 shadow-sm">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-slate-500">集群主机节点在线率</span>
            <div className="h-9 w-9 rounded-lg bg-emerald-50 text-emerald-600 flex items-center justify-center">
              <Cpu className="h-5 w-5" />
            </div>
          </div>
          <div className="mt-3 flex items-baseline gap-2">
            <span className="text-3xl font-bold text-slate-900">{stats?.online_agents ?? 0}</span>
            <span className="text-xs text-slate-500">/ {stats?.total_agents ?? 0} 台节点在线</span>
          </div>
          <div className="mt-2 text-xs text-slate-500 flex items-center justify-between">
            <span>策略版本：v{stats?.latest_rules_version ?? 1}</span>
            <button onClick={() => navigate('/agents')} className="text-indigo-600 hover:underline font-medium">
              节点管理 →
            </button>
          </div>
        </div>
      </div>

      {/* 存储后端状态条（SQLite / MySQL + 本地 / S3-MinIO 录像归档） */}
      {storageInfo && (
        <div className="bg-white rounded-xl border border-slate-200 px-5 py-3.5 shadow-sm flex flex-col lg:flex-row lg:items-center lg:justify-between gap-3">
          <div className="flex flex-wrap items-center gap-3 text-xs">
            <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-slate-100 text-slate-800 font-semibold">
              <Database className="h-3.5 w-3.5 text-indigo-600" />
              数据库：{storageInfo.database.driver.toUpperCase()}
              <span className="font-mono font-normal text-slate-500 ml-1">
                ({storageInfo.database.summary})
              </span>
            </span>
            <span
              className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg font-semibold border ${
                storageInfo.storage.s3_enabled
                  ? 'bg-sky-50 text-sky-800 border-sky-200'
                  : 'bg-slate-50 text-slate-700 border-slate-200'
              }`}
            >
              {storageInfo.storage.s3_enabled ? (
                <>
                  <Cloud className="h-3.5 w-3.5 text-sky-600" />
                  S3/MinIO 归档已启用 ({storageInfo.storage.s3_bucket})
                </>
              ) : (
                <>
                  <HardDrive className="h-3.5 w-3.5 text-slate-500" />
                  录像存储：本地磁盘 ({storageInfo.storage.local_dir || './records'})
                </>
              )}
            </span>
            {storageInfo.storage.s3_enabled && (
              <span className="text-slate-500">
                已归档 S3：TTY {storageInfo.counts.tty_s3} / SSH {storageInfo.counts.ssh_s3}
                {' · '}本地待归档：{storageInfo.counts.tty_local + storageInfo.counts.ssh_local}
              </span>
            )}
            {storageMsg && (
              <span className={storageMsg.ok ? 'text-emerald-600 font-medium' : 'text-rose-600 font-medium'}>
                {storageMsg.text}
              </span>
            )}
          </div>
          {isAdmin && (
            <div className="flex items-center gap-2 shrink-0">
              <button
                onClick={handleTestStorage}
                disabled={testingStorage}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-slate-100 hover:bg-slate-200 text-slate-700 disabled:opacity-50"
              >
                <ShieldCheck className="h-3.5 w-3.5 text-emerald-600" />
                {testingStorage ? '检测中...' : '存储健康检测'}
              </button>
              {storageInfo.storage.s3_enabled && (
                <button
                  onClick={handleArchivePending}
                  disabled={archivingS3}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-sky-600 hover:bg-sky-700 text-white disabled:opacity-50"
                >
                  <UploadCloud className="h-3.5 w-3.5" />
                  {archivingS3 ? '归档提交中...' : '补齐归档存量录像'}
                </button>
              )}
            </div>
          )}
        </div>
      )}

      {/* Charts Row */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        {/* 7-day trend */}
        <div className="lg:col-span-2 bg-white rounded-xl border border-slate-200 p-5 shadow-sm">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h2 className="text-sm font-semibold text-slate-900">近 7 天拦截、告警与会话趋势</h2>
              <p className="text-xs text-slate-400">按日汇总安全事件与终端录像数</p>
            </div>
            <div className="flex items-center gap-3 text-xs text-slate-600">
              <span className="inline-flex items-center gap-1.5">
                <span className="h-2.5 w-2.5 rounded-sm bg-rose-500" /> 阻断
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="h-2.5 w-2.5 rounded-sm bg-amber-400" /> 告警
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="h-2.5 w-2.5 rounded-sm bg-indigo-500" /> 录像
              </span>
            </div>
          </div>

          <div className="h-52 flex items-end justify-between gap-3 pt-4 px-2">
            {(stats?.trend_7d || []).map((pt) => {
              const blkH = Math.round((pt.blocked / maxTrend) * 140)
              const altH = Math.round((pt.alert / maxTrend) * 140)
              const sessH = Math.round((pt.sessions / maxTrend) * 140)
              return (
                <div key={pt.date} className="flex-1 flex flex-col items-center gap-2">
                  <div className="w-full flex items-end justify-center gap-1.5 h-36">
                    <div
                      title={`阻断: ${pt.blocked}`}
                      style={{ height: `${Math.max(pt.blocked > 0 ? 6 : 2, blkH)}px` }}
                      className="w-3 sm:w-4 rounded-t bg-rose-500 transition-all"
                    />
                    <div
                      title={`告警: ${pt.alert}`}
                      style={{ height: `${Math.max(pt.alert > 0 ? 6 : 2, altH)}px` }}
                      className="w-3 sm:w-4 rounded-t bg-amber-400 transition-all"
                    />
                    <div
                      title={`录像: ${pt.sessions}`}
                      style={{ height: `${Math.max(pt.sessions > 0 ? 6 : 2, sessH)}px` }}
                      className="w-3 sm:w-4 rounded-t bg-indigo-500 transition-all"
                    />
                  </div>
                  <div className="text-[11px] font-mono text-slate-500">{pt.date}</div>
                </div>
              )
            })}
          </div>
        </div>

        {/* Top Rules & Source Distribution */}
        <div className="bg-white rounded-xl border border-slate-200 p-5 shadow-sm flex flex-col justify-between gap-4">
          <div>
            <h2 className="text-sm font-semibold text-slate-900 mb-3">高频触发规则 Top 6</h2>
            {(stats?.top_rules || []).length === 0 ? (
              <div className="text-xs text-slate-400 py-4">暂无触发数据</div>
            ) : (
              <div className="space-y-2.5">
                {stats!.top_rules.map((item) => {
                  const maxVal = stats!.top_rules[0]?.count || 1
                  const pct = Math.max(8, Math.round((item.count / maxVal) * 100))
                  return (
                    <div key={item.name}>
                      <div className="flex justify-between text-xs mb-1">
                        <span className="font-mono font-medium text-slate-700">{item.name}</span>
                        <span className="font-semibold text-slate-900">{item.count}</span>
                      </div>
                      <div className="h-1.5 rounded-full bg-slate-100 overflow-hidden">
                        <div className="h-full rounded-full bg-indigo-600" style={{ width: `${pct}%` }} />
                      </div>
                    </div>
                  )
                })}
              </div>
            )}
          </div>

          <div className="pt-3 border-t border-slate-100">
            <h3 className="text-xs font-semibold text-slate-600 mb-2">高风险主机 Top 6</h3>
            <div className="flex flex-wrap gap-1.5 mb-3">
              {(stats?.top_hosts || []).length === 0 ? (
                <span className="text-[11px] text-slate-400">暂无数据</span>
              ) : (
                stats!.top_hosts.map((h) => (
                  <button
                    key={h.name}
                    onClick={() => navigate(`/events?q=${encodeURIComponent(h.name)}`)}
                    className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[11px] font-mono bg-rose-50 hover:bg-rose-100 text-rose-700 border border-rose-200"
                  >
                    {h.name}
                    <strong>{h.count}</strong>
                  </button>
                ))
              )}
            </div>
            <h3 className="text-xs font-semibold text-slate-600 mb-2">拦截来源分布</h3>
            <div className="flex flex-wrap gap-1.5">
              {(stats?.source_dist || []).map((s) => (
                <span
                  key={s.name}
                  className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[11px] font-mono bg-slate-100 text-slate-700 border border-slate-200"
                >
                  {s.name}
                  <strong className="text-indigo-700">{s.count}</strong>
                </span>
              ))}
            </div>
          </div>
        </div>
      </div>

      {/* Recent High-Risk Events */}
      <div className="bg-white rounded-xl border border-slate-200 shadow-sm overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200 flex items-center justify-between">
          <div className="flex items-center gap-2">
            <ShieldCheck className="h-4 w-4 text-indigo-600" />
            <h2 className="text-sm font-semibold text-slate-900">最新安全阻断与告警事件</h2>
          </div>
          <button
            onClick={() => navigate('/events')}
            className="text-xs font-medium text-indigo-600 hover:text-indigo-700"
          >
            查看全部日志 →
          </button>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="bg-slate-50 text-[11px] uppercase text-slate-500 border-b border-slate-200">
                <th className="py-2.5 px-4 font-semibold">时间 / 主机</th>
                <th className="py-2.5 px-4 font-semibold">类型 / 级别</th>
                <th className="py-2.5 px-4 font-semibold">来源 / 规则</th>
                <th className="py-2.5 px-4 font-semibold">操作者 / 终端</th>
                <th className="py-2.5 px-4 font-semibold">高危命令与目标</th>
                <th className="py-2.5 px-4 font-semibold">状态</th>
                <th className="py-2.5 px-4 font-semibold text-right">关联回放</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 text-xs">
              {(stats?.recent_events || []).length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-10 text-center text-slate-400">
                    暂无安全事件记录
                  </td>
                </tr>
              ) : (
                stats!.recent_events.map((ev) => {
                  const st = eventStatusLabel(ev.status)
                  return (
                    <tr key={ev.id} className="hover:bg-slate-50/80">
                      <td className="py-3 px-4 font-mono text-slate-600 whitespace-nowrap">
                        <div>{formatDateTime(ev.occurred_at)}</div>
                        <div className="text-[11px] text-indigo-700 font-medium">{ev.hostname || 'local'}</div>
                      </td>
                      <td className="py-3 px-4 whitespace-nowrap">
                        <div className="flex items-center gap-1.5">
                          <span
                            className={`px-1.5 py-0.5 rounded text-[11px] font-semibold ${
                              ev.event_type === 'BLOCKED'
                                ? 'bg-rose-600 text-white'
                                : 'bg-amber-500 text-white'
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
                        <div className="font-mono font-medium text-slate-800">{ev.rule_id}</div>
                        <div className="text-[11px] font-mono text-slate-400">{ev.source}</div>
                      </td>
                      <td className="py-3 px-4 whitespace-nowrap">
                        <div className="font-medium text-slate-800">{ev.username}</div>
                        <div className="text-[11px] font-mono text-slate-400">
                          {ev.tty_name} · pid={ev.pid}
                        </div>
                      </td>
                      <td className="py-3 px-4 font-mono text-slate-800 max-w-xs truncate" title={`${ev.binary} ${ev.target}`}>
                        <span className="font-semibold text-indigo-700">{ev.binary}</span>{' '}
                        <span className="text-slate-600">{ev.target}</span>
                      </td>
                      <td className="py-3 px-4 whitespace-nowrap">
                        <span className={`px-2 py-0.5 rounded text-[11px] font-medium ${st.cls}`}>
                          {st.text}
                        </span>
                      </td>
                      <td className="py-3 px-4 text-right whitespace-nowrap">
                        {ev.session_id ? (
                          <button
                            onClick={() => navigate(`/sessions?play=${ev.session_id}&t=${ev.rel_sec}`)}
                            className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md bg-indigo-50 hover:bg-indigo-100 text-indigo-700 font-medium"
                          >
                            <Play className="h-3 w-3 fill-current" />
                            回放
                          </button>
                        ) : (
                          <span className="text-slate-400">无终端</span>
                        )}
                      </td>
                    </tr>
                  )
                })
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  )
}
