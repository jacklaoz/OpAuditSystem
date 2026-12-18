import React, { useCallback, useEffect, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import {
  ChevronLeft,
  ChevronRight,
  Clock,
  Database,
  Film,
  Loader2,
  Play,
  RefreshCw,
  Search,
  ShieldAlert,
  Sparkles,
  Terminal,
  Wrench,
} from 'lucide-react'
import { api } from '../api'
import { AsciinemaModal } from '../components/AsciinemaModal'
import { SSHAsciinemaModal } from '../components/SSHAsciinemaModal'
import { useAuth } from '../context/AuthContext'
import type {
  AuditEvent,
  DBAuditLog,
  GlobalSearchResult,
  RecordingSearchHit,
  SearchIndexStatus,
  SSHCommandLog,
} from '../types'
import { formatDateTime, formatRelSec, severityBadgeClass } from '../utils/format'

type ScopeTab = 'all' | 'recordings' | 'commands' | 'events' | 'db'

type ActivePlayback =
  | { type: 'tty'; sessionId: number; seek: number; keyword: string; tab?: 'events' | 'transcript' }
  | { type: 'ssh'; sessionId: number; seek: number; keyword: string; tab?: 'commands' | 'transcript' }
  | null

function highlightPlain(text: string, query: string): React.ReactNode {
  const kw = query.trim().replace(/^"|"$/g, '')
  if (!kw || !text) return text
  const terms = kw.split(/\s+/).filter(Boolean).slice(0, 6)
  if (terms.length === 0) return text
  const primary = terms[0]
  const low = text.toLowerCase()
  const lowTok = primary.toLowerCase()
  const parts: React.ReactNode[] = []
  let pos = 0
  let idx = low.indexOf(lowTok, pos)
  let k = 0
  while (idx !== -1) {
    if (idx > pos) parts.push(text.slice(pos, idx))
    parts.push(
      <mark key={k++} className="bg-amber-300 text-slate-950 rounded px-0.5 font-semibold">
        {text.slice(idx, idx + primary.length)}
      </mark>
    )
    pos = idx + primary.length
    idx = low.indexOf(lowTok, pos)
  }
  if (pos < text.length) parts.push(text.slice(pos))
  return parts.length > 0 ? parts : text
}

function protocolBadge(proto: string, sessionType: string) {
  switch (proto) {
    case 'ebpf_tty':
      return { label: 'eBPF TTY', cls: 'bg-emerald-50 text-emerald-700 border-emerald-200' }
    case 'ssh_gateway':
      return { label: 'SSH :2222 网关', cls: 'bg-violet-50 text-violet-700 border-violet-200' }
    case 'k8s_exec':
      return { label: 'K8s Pod Exec', cls: 'bg-sky-50 text-sky-700 border-sky-200' }
    case 'webssh':
      return { label: 'WebSSH 终端', cls: 'bg-indigo-50 text-indigo-700 border-indigo-200' }
    default:
      return {
        label: sessionType === 'tty' ? 'eBPF TTY' : 'SSH 录像',
        cls: 'bg-slate-100 text-slate-700 border-slate-200',
      }
  }
}

function engineLabel(engine: string) {
  switch (engine) {
    case 'sqlite_fts5_trigram':
      return 'SQLite FTS5 (trigram)'
    case 'mysql_fulltext_ngram':
      return 'MySQL FULLTEXT (ngram)'
    case 'mysql_fulltext':
      return 'MySQL FULLTEXT'
    default:
      return 'SQL LIKE Fallback'
  }
}

export function GlobalSearchPage() {
  const { isAdmin } = useAuth()
  const [searchParams, setSearchParams] = useSearchParams()

  const [inputQ, setInputQ] = useState(searchParams.get('q') || '')
  const [activeQ, setActiveQ] = useState(searchParams.get('q') || '')
  const [scope, setScope] = useState<ScopeTab>((searchParams.get('scope') as ScopeTab) || 'all')
  const [sessionType, setSessionType] = useState('')
  const [protocol, setProtocol] = useState('')
  const [host, setHost] = useState('')
  const [username, setUsername] = useState('')
  const [fromDate, setFromDate] = useState('')
  const [toDate, setToDate] = useState('')
  const [page, setPage] = useState(1)
  const pageSize = 20

  const [result, setResult] = useState<GlobalSearchResult | null>(null)
  const [searching, setSearching] = useState(false)
  const [searchErr, setSearchErr] = useState('')

  const [idxStatus, setIdxStatus] = useState<SearchIndexStatus | null>(null)
  const [queuePending, setQueuePending] = useState(0)
  const [backfillBusy, setBackfillBusy] = useState(false)
  const [rebuildBusy, setRebuildBusy] = useState(false)
  const [toast, setToast] = useState('')

  const [playback, setPlayback] = useState<ActivePlayback>(null)

  const loadIndexStatus = useCallback(async () => {
    try {
      const res = await api.getSearchIndexStatus()
      setIdxStatus(res.status)
      setQueuePending(res.queue_pending || 0)
    } catch {
      // ignore
    }
  }, [])

  useEffect(() => {
    loadIndexStatus()
  }, [loadIndexStatus])

  // 响应顶部快捷搜索框 URL 变化
  useEffect(() => {
    const qp = searchParams.get('q') || ''
    const sp = (searchParams.get('scope') as ScopeTab) || 'all'
    if (qp !== activeQ) {
      setInputQ(qp)
      setActiveQ(qp)
      setPage(1)
    }
    if (sp !== scope && ['all', 'recordings', 'commands', 'events', 'db'].includes(sp)) {
      setScope(sp)
    }
  }, [searchParams]) // eslint-disable-line react-hooks/exhaustive-deps

  const runSearch = useCallback(async () => {
    const qTrim = activeQ.trim()
    if (!qTrim) {
      setResult(null)
      setSearchErr('')
      return
    }
    setSearching(true)
    setSearchErr('')
    try {
      const res = await api.globalSearch({
        q: qTrim,
        scope,
        session_type: sessionType || undefined,
        protocol: protocol || undefined,
        host: host.trim() || undefined,
        username: username.trim() || undefined,
        from: fromDate || undefined,
        to: toDate || undefined,
        page,
        page_size: pageSize,
      })
      setResult(res)
    } catch (err) {
      setSearchErr(err instanceof Error ? err.message : '全文检索失败')
    } finally {
      setSearching(false)
    }
  }, [activeQ, scope, sessionType, protocol, host, username, fromDate, toDate, page])

  useEffect(() => {
    runSearch()
  }, [runSearch])

  const submitSearch = (kw?: string, nextScope?: ScopeTab) => {
    const qVal = (kw !== undefined ? kw : inputQ).trim()
    const scVal = nextScope || scope
    setInputQ(qVal)
    setActiveQ(qVal)
    setScope(scVal)
    setPage(1)
    const nextParams = new URLSearchParams()
    if (qVal) nextParams.set('q', qVal)
    if (scVal !== 'all') nextParams.set('scope', scVal)
    setSearchParams(nextParams, { replace: true })
  }

  const handleBackfill = async (force = false) => {
    setBackfillBusy(true)
    setToast('')
    try {
      const res = await api.backfillSearchIndex(force)
      setIdxStatus(res.status)
      setToast(
        `录像补全索引完成：TTY ${res.indexed_tty} 场 + SSH/K8s ${res.indexed_ssh} 场，写入 ${res.chunks_written} 个文本切片`
      )
      if (activeQ.trim()) runSearch()
    } catch (err) {
      alert(err instanceof Error ? err.message : '补全索引失败')
    } finally {
      setBackfillBusy(false)
    }
  }

  const handleRebuild = async () => {
    if (!confirm('将重建全部倒排索引并刷新未索引录像，确定继续吗？')) return
    setRebuildBusy(true)
    setToast('')
    try {
      const res = await api.rebuildSearchIndex(true)
      setIdxStatus(res.status)
      setToast(
        `倒排索引已全量重建 (${engineLabel(res.engine)})：重索引 ${res.indexed_tty + res.indexed_ssh} 场录像，共 ${res.chunks_written} 个切片`
      )
      if (activeQ.trim()) runSearch()
    } catch (err) {
      alert(err instanceof Error ? err.message : '重建索引失败')
    } finally {
      setRebuildBusy(false)
    }
  }

  const openRecordingHit = (hit: RecordingSearchHit) => {
    setPlayback({
      type: hit.session_type,
      sessionId: hit.session_id,
      seek: hit.match_sec,
      keyword: activeQ.trim().replace(/^"|"$/g, ''),
      tab: 'transcript',
    })
  }

  const openCommandHit = (cmd: SSHCommandLog) => {
    setPlayback({
      type: 'ssh',
      sessionId: cmd.session_id,
      seek: cmd.rel_sec || 0,
      keyword: activeQ.trim().replace(/^"|"$/g, ''),
      tab: 'commands',
    })
  }

  const openEventHit = (ev: AuditEvent) => {
    if (!ev.session_id) return
    setPlayback({
      type: 'tty',
      sessionId: ev.session_id,
      seek: ev.rel_sec || 0,
      keyword: activeQ.trim().replace(/^"|"$/g, ''),
      tab: 'events',
    })
  }

  const activeScopeTotal =
    scope === 'recordings'
      ? result?.recordings_total || 0
      : scope === 'commands'
        ? result?.commands_total || 0
        : scope === 'events'
          ? result?.events_total || 0
          : scope === 'db'
            ? result?.db_logs_total || 0
            : 0
  const totalPages = Math.max(1, Math.ceil(activeScopeTotal / pageSize))

  const totalRecordings = (idxStatus?.total_tty_sessions || 0) + (idxStatus?.total_ssh_sessions || 0)
  const indexedRecordings = (idxStatus?.indexed_recordings || 0) + (idxStatus?.empty_recordings || 0)

  return (
    <div className="space-y-5">
      {/* Header & Engine Status */}
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold text-slate-900 flex items-center gap-2">
            <Sparkles className="h-5 w-5 text-indigo-600" />
            全局全文检索与跨录像搜屏
          </h1>
          <p className="text-xs text-slate-500 mt-0.5">
            SQLite FTS5 (trigram) / MySQL FULLTEXT (ngram) 联合倒排索引 · 一键跨全站录像搜屏并精确直跳回放秒数
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {idxStatus && (
            <span className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-indigo-50 border border-indigo-200 text-xs font-medium text-indigo-700">
              <span className="h-2 w-2 rounded-full bg-indigo-500" />
              {engineLabel(idxStatus.engine)}
            </span>
          )}
          {isAdmin && (
            <>
              <button
                onClick={() => handleBackfill(false)}
                disabled={backfillBusy}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-white border border-slate-200 hover:bg-slate-50 text-slate-700 shadow-xs disabled:opacity-50"
              >
                {backfillBusy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <RefreshCw className="h-3.5 w-3.5 text-emerald-600" />}
                补全录像索引
                {(idxStatus?.pending_recordings || 0) > 0 && (
                  <span className="px-1.5 py-0.2 rounded-full bg-amber-100 text-amber-700 text-[10px] font-bold">
                    {idxStatus?.pending_recordings}
                  </span>
                )}
              </button>
              <button
                onClick={handleRebuild}
                disabled={rebuildBusy}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-white border border-slate-200 hover:bg-slate-50 text-slate-700 shadow-xs disabled:opacity-50"
              >
                {rebuildBusy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Wrench className="h-3.5 w-3.5 text-indigo-600" />}
                全量重建索引
              </button>
            </>
          )}
        </div>
      </div>

      {/* Index Coverage Bar */}
      {idxStatus && (
        <div className="grid grid-cols-2 sm:grid-cols-5 gap-3">
          <div className="bg-white rounded-xl border border-slate-200 px-3.5 py-2.5 shadow-2xs">
            <div className="text-[11px] text-slate-500">录像全文索引覆盖</div>
            <div className="text-base font-bold text-slate-900 mt-0.5">
              {indexedRecordings} <span className="text-xs font-normal text-slate-400">/ {totalRecordings} 场</span>
            </div>
            <div className="text-[10px] text-slate-400 mt-0.5">
              待补全 {idxStatus.pending_recordings} · 队列 {queuePending}
            </div>
          </div>
          <div className="bg-white rounded-xl border border-slate-200 px-3.5 py-2.5 shadow-2xs">
            <div className="text-[11px] text-slate-500">搜屏文本切片</div>
            <div className="text-base font-bold text-indigo-600 mt-0.5">{idxStatus.total_text_chunks.toLocaleString()}</div>
            <div className="text-[10px] text-slate-400 mt-0.5">
              已清洗 {(idxStatus.total_indexed_chars / 1024).toFixed(1)} KB 纯文本
            </div>
          </div>
          <div className="bg-white rounded-xl border border-slate-200 px-3.5 py-2.5 shadow-2xs">
            <div className="text-[11px] text-slate-500">SSH / K8s 命令索引</div>
            <div className="text-base font-bold text-slate-900 mt-0.5">{idxStatus.total_commands.toLocaleString()}</div>
            <div className="text-[10px] text-slate-400 mt-0.5">FTS 实时触发器同步</div>
          </div>
          <div className="bg-white rounded-xl border border-slate-200 px-3.5 py-2.5 shadow-2xs">
            <div className="text-[11px] text-slate-500">eBPF 内核审计事件</div>
            <div className="text-base font-bold text-slate-900 mt-0.5">{idxStatus.total_audit_events.toLocaleString()}</div>
            <div className="text-[10px] text-slate-400 mt-0.5">Exec / VFS 阻断与告警</div>
          </div>
          <div className="bg-white rounded-xl border border-slate-200 px-3.5 py-2.5 shadow-2xs">
            <div className="text-[11px] text-slate-500">数据库 SQL 审计</div>
            <div className="text-base font-bold text-slate-900 mt-0.5">{idxStatus.total_db_audit_logs.toLocaleString()}</div>
            <div className="text-[10px] text-slate-400 mt-0.5">MySQL / PG / Redis</div>
          </div>
        </div>
      )}

      {toast && (
        <div className="px-4 py-2.5 rounded-xl bg-emerald-50 border border-emerald-200 text-xs text-emerald-800 font-medium">
          {toast}
        </div>
      )}

      {/* Search Box & Filters */}
      <div className="bg-white rounded-2xl border border-slate-200 p-4 shadow-xs space-y-3">
        <form
          onSubmit={(e) => {
            e.preventDefault()
            submitSearch()
          }}
          className="flex flex-col sm:flex-row gap-2.5"
        >
          <div className="relative flex-1">
            <Search className="h-4.5 w-4.5 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={inputQ}
              onChange={(e) => setInputQ(e.target.value)}
              placeholder='输入命令、屏幕输出、报错信息、IP、文件名或中文关键词（支持空格多词 AND 或 "精确短语"）...'
              className="w-full pl-10 pr-4 py-2.5 rounded-xl border border-slate-300 text-sm text-slate-900 focus:outline-none focus:ring-2 focus:ring-indigo-500 focus:border-indigo-500"
            />
          </div>
          <button
            type="submit"
            disabled={searching}
            className="inline-flex items-center justify-center gap-2 px-5 py-2.5 rounded-xl bg-indigo-600 hover:bg-indigo-700 text-white text-sm font-medium shadow-xs disabled:opacity-50 shrink-0"
          >
            {searching ? <Loader2 className="h-4 w-4 animate-spin" /> : <Search className="h-4 w-4" />}
            全文检索
          </button>
        </form>

        {/* Quick examples + Filters */}
        <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="text-slate-400">快捷示例：</span>
            {['passwd', 'chmod', 'sudo', 'SELECT', 'error', 'root', 'kubectl'].map((preset) => (
              <button
                key={preset}
                type="button"
                onClick={() => submitSearch(preset)}
                className="px-2 py-0.5 rounded-md bg-slate-100 hover:bg-indigo-50 hover:text-indigo-700 text-slate-600 font-mono text-[11px] transition-colors"
              >
                {preset}
              </button>
            ))}
          </div>
          {result && (
            <div className="text-[11px] text-slate-500 flex items-center gap-2">
              <Clock className="h-3.5 w-3.5 text-indigo-500" />
              耗时 <span className="font-mono font-semibold text-slate-800">{result.took_ms} ms</span>
              <span>· 引擎：{engineLabel(result.engine)}</span>
            </div>
          )}
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-2.5 pt-1 border-t border-slate-100">
          <select
            value={sessionType}
            onChange={(e) => {
              setSessionType(e.target.value)
              setPage(1)
            }}
            className="px-2.5 py-1.5 rounded-lg border border-slate-200 text-xs bg-white"
          >
            <option value="">全部录像来源</option>
            <option value="tty">仅 eBPF TTY 录像</option>
            <option value="ssh">仅 SSH / K8s 录像</option>
          </select>

          <select
            value={protocol}
            onChange={(e) => {
              setProtocol(e.target.value)
              setPage(1)
            }}
            className="px-2.5 py-1.5 rounded-lg border border-slate-200 text-xs bg-white"
          >
            <option value="">全部接入协议</option>
            <option value="ebpf_tty">eBPF TTY</option>
            <option value="webssh">WebSSH</option>
            <option value="ssh_gateway">SSH :2222 网关</option>
            <option value="k8s_exec">K8s Pod Exec</option>
          </select>

          <input
            type="text"
            value={host}
            onChange={(e) => {
              setHost(e.target.value)
              setPage(1)
            }}
            placeholder="主机名 / IP 过滤"
            className="px-2.5 py-1.5 rounded-lg border border-slate-200 text-xs"
          />

          <input
            type="text"
            value={username}
            onChange={(e) => {
              setUsername(e.target.value)
              setPage(1)
            }}
            placeholder="操作用户名过滤"
            className="px-2.5 py-1.5 rounded-lg border border-slate-200 text-xs"
          />

          <input
            type="date"
            value={fromDate}
            onChange={(e) => {
              setFromDate(e.target.value)
              setPage(1)
            }}
            className="px-2.5 py-1.5 rounded-lg border border-slate-200 text-xs"
          />

          <input
            type="date"
            value={toDate}
            onChange={(e) => {
              setToDate(e.target.value)
              setPage(1)
            }}
            className="px-2.5 py-1.5 rounded-lg border border-slate-200 text-xs"
          />
        </div>
      </div>

      {searchErr && (
        <div className="px-4 py-3 rounded-xl bg-rose-50 border border-rose-200 text-xs text-rose-700">{searchErr}</div>
      )}

      {/* Result Tabs */}
      {result && (
        <>
          <div className="flex flex-wrap items-center gap-2 border-b border-slate-200 pb-2">
            {(
              [
                {
                  id: 'all',
                  label: '全部命中',
                  count:
                    result.recordings_total + result.commands_total + result.events_total + result.db_logs_total,
                  icon: Sparkles,
                },
                { id: 'recordings', label: '跨录像搜屏', count: result.recordings_total, icon: Film },
                { id: 'commands', label: 'SSH / K8s 命令', count: result.commands_total, icon: Terminal },
                { id: 'events', label: 'eBPF 审计事件', count: result.events_total, icon: ShieldAlert },
                { id: 'db', label: '数据库 SQL', count: result.db_logs_total, icon: Database },
              ] as const
            ).map((t) => {
              const Icon = t.icon
              const active = scope === t.id
              return (
                <button
                  key={t.id}
                  onClick={() => submitSearch(activeQ, t.id)}
                  className={`inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl text-xs font-medium transition-colors ${
                    active
                      ? 'bg-indigo-600 text-white shadow-xs'
                      : 'bg-white border border-slate-200 text-slate-700 hover:bg-slate-50'
                  }`}
                >
                  <Icon className="h-3.5 w-3.5" />
                  <span>{t.label}</span>
                  <span
                    className={`px-1.5 py-0.2 rounded-full text-[10px] font-bold ${
                      active ? 'bg-white/20 text-white' : 'bg-slate-100 text-slate-600'
                    }`}
                  >
                    {t.count}
                  </span>
                </button>
              )
            })}
          </div>

          {/* 1. Cross-Recording Screen Search Results */}
          {(scope === 'all' || scope === 'recordings') && (
            <section className="space-y-3">
              <div className="flex items-center justify-between">
                <h2 className="text-sm font-bold text-slate-800 flex items-center gap-2">
                  <Film className="h-4 w-4 text-indigo-600" />
                  跨录像屏幕内容命中 ({result.recordings_total})
                </h2>
                {scope === 'all' && result.recordings_total > result.recordings.length && (
                  <button
                    onClick={() => submitSearch(activeQ, 'recordings')}
                    className="text-xs text-indigo-600 hover:underline font-medium"
                  >
                    查看全部 {result.recordings_total} 条录像搜屏命中 →
                  </button>
                )}
              </div>

              {result.recordings.length === 0 ? (
                <div className="bg-white rounded-xl border border-slate-200 py-8 text-center text-xs text-slate-400">
                  未在终端录像屏幕输出中命中 “{result.query}”
                </div>
              ) : (
                <div className="space-y-2.5">
                  {result.recordings.map((hit) => {
                    const pb = protocolBadge(hit.protocol, hit.session_type)
                    return (
                      <div
                        key={hit.chunk_id}
                        className="bg-white rounded-xl border border-slate-200 hover:border-indigo-300 shadow-2xs transition-colors overflow-hidden"
                      >
                        <div className="px-4 py-2.5 bg-slate-50/80 border-b border-slate-100 flex flex-wrap items-center justify-between gap-2">
                          <div className="flex flex-wrap items-center gap-2 text-xs">
                            <span className={`px-2 py-0.5 rounded-md border text-[11px] font-semibold ${pb.cls}`}>
                              {pb.label}
                            </span>
                            <span className="font-mono font-semibold text-slate-800">
                              {hit.asset_name ? `${hit.asset_name} (${hit.host})` : hit.host || '-'}
                            </span>
                            <span className="text-slate-500">操作者：{hit.username || '-'}</span>
                            <span className="text-slate-400">· {formatDateTime(hit.recorded_at)}</span>
                            <span className="px-1.5 py-0.5 rounded bg-slate-200/70 text-slate-700 font-mono text-[10px]">
                              会话 #{hit.session_id} · 片段命中 {hit.hit_count} 行
                            </span>
                          </div>
                          <button
                            onClick={() => openRecordingHit(hit)}
                            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white text-xs font-medium shadow-xs"
                          >
                            <Play className="h-3.5 w-3.5" />
                            直跳回放 {formatRelSec(hit.match_sec)}
                          </button>
                        </div>

                        {/* Terminal Screen Preview */}
                        <div className="bg-slate-950 px-4 py-3 font-mono text-xs space-y-1 overflow-x-auto">
                          {hit.context_before && (
                            <div className="text-slate-500 truncate select-text">{hit.context_before}</div>
                          )}
                          <div className="text-slate-100 flex items-start gap-2.5">
                            <span className="text-amber-400 shrink-0 font-semibold">
                              [{formatRelSec(hit.match_sec)}]
                            </span>
                            <span className="break-all whitespace-pre-wrap">
                              {hit.snippet_match ? (
                                <>
                                  {hit.snippet_before}
                                  <mark className="bg-amber-400 text-slate-950 rounded px-1 font-bold">
                                    {hit.snippet_match}
                                  </mark>
                                  {hit.snippet_after}
                                </>
                              ) : (
                                hit.match_line
                              )}
                            </span>
                          </div>
                          {hit.context_after && (
                            <div className="text-slate-500 truncate select-text">{hit.context_after}</div>
                          )}
                        </div>
                      </div>
                    )
                  })}
                </div>
              )}
            </section>
          )}

          {/* 2. SSH / K8s Command Hits */}
          {(scope === 'all' || scope === 'commands') && (
            <section className="space-y-3">
              <div className="flex items-center justify-between">
                <h2 className="text-sm font-bold text-slate-800 flex items-center gap-2">
                  <Terminal className="h-4 w-4 text-violet-600" />
                  SSH / K8s 命令审计命中 ({result.commands_total})
                </h2>
                {scope === 'all' && result.commands_total > result.commands.length && (
                  <button
                    onClick={() => submitSearch(activeQ, 'commands')}
                    className="text-xs text-indigo-600 hover:underline font-medium"
                  >
                    查看全部 {result.commands_total} 条命令命中 →
                  </button>
                )}
              </div>

              {result.commands.length === 0 ? (
                <div className="bg-white rounded-xl border border-slate-200 py-6 text-center text-xs text-slate-400">
                  未在 SSH / K8s 命令审计中命中 “{result.query}”
                </div>
              ) : (
                <div className="bg-white rounded-xl border border-slate-200 overflow-hidden shadow-2xs">
                  <div className="overflow-x-auto">
                    <table className="w-full text-left border-collapse text-xs">
                      <thead>
                        <tr className="bg-slate-50 text-[11px] uppercase text-slate-500 border-b border-slate-200">
                          <th className="py-2.5 px-3">时间</th>
                          <th className="py-2.5 px-3">资产 / 操作者</th>
                          <th className="py-2.5 px-3">风险与动作</th>
                          <th className="py-2.5 px-3">命令内容</th>
                          <th className="py-2.5 px-3 text-right">直跳回放</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-100">
                        {result.commands.map((cmd) => (
                          <tr key={cmd.id} className="hover:bg-slate-50/70">
                            <td className="py-2.5 px-3 whitespace-nowrap text-slate-500">
                              {formatDateTime(cmd.executed_at)}
                            </td>
                            <td className="py-2.5 px-3 whitespace-nowrap">
                              <div className="font-medium text-slate-800">{cmd.asset_name || cmd.host}</div>
                              <div className="text-[11px] text-slate-500">
                                {cmd.web_username} → {cmd.remote_user}@{cmd.host}
                              </div>
                            </td>
                            <td className="py-2.5 px-3 whitespace-nowrap">
                              <span
                                className={`px-1.5 py-0.5 rounded text-[10px] font-semibold mr-1 ${
                                  cmd.action === 'BLOCK'
                                    ? 'bg-rose-600 text-white'
                                    : cmd.action === 'ALERT'
                                      ? 'bg-amber-500 text-white'
                                      : 'bg-slate-100 text-slate-600'
                                }`}
                              >
                                {cmd.action}
                              </span>
                              <span className="text-[11px] text-slate-500">{cmd.risk_level}</span>
                            </td>
                            <td className="py-2.5 px-3 font-mono text-slate-800 break-all max-w-xl">
                              {highlightPlain(cmd.command, result.query)}
                            </td>
                            <td className="py-2.5 px-3 text-right whitespace-nowrap">
                              <button
                                onClick={() => openCommandHit(cmd)}
                                className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-indigo-50 hover:bg-indigo-100 text-indigo-700 font-medium"
                              >
                                <Play className="h-3 w-3" />
                                {formatRelSec(cmd.rel_sec)}
                              </button>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}
            </section>
          )}

          {/* 3. eBPF Audit Event Hits */}
          {(scope === 'all' || scope === 'events') && (
            <section className="space-y-3">
              <div className="flex items-center justify-between">
                <h2 className="text-sm font-bold text-slate-800 flex items-center gap-2">
                  <ShieldAlert className="h-4 w-4 text-rose-600" />
                  eBPF 内核审计与阻断事件命中 ({result.events_total})
                </h2>
                {scope === 'all' && result.events_total > result.events.length && (
                  <button
                    onClick={() => submitSearch(activeQ, 'events')}
                    className="text-xs text-indigo-600 hover:underline font-medium"
                  >
                    查看全部 {result.events_total} 条事件命中 →
                  </button>
                )}
              </div>

              {result.events.length === 0 ? (
                <div className="bg-white rounded-xl border border-slate-200 py-6 text-center text-xs text-slate-400">
                  未在 eBPF 审计事件中命中 “{result.query}”
                </div>
              ) : (
                <div className="bg-white rounded-xl border border-slate-200 overflow-hidden shadow-2xs">
                  <div className="overflow-x-auto">
                    <table className="w-full text-left border-collapse text-xs">
                      <thead>
                        <tr className="bg-slate-50 text-[11px] uppercase text-slate-500 border-b border-slate-200">
                          <th className="py-2.5 px-3">时间</th>
                          <th className="py-2.5 px-3">主机 / 用户</th>
                          <th className="py-2.5 px-3">级别与类型</th>
                          <th className="py-2.5 px-3">程序 / 目标 / 规则</th>
                          <th className="py-2.5 px-3 text-right">回放现场</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-100">
                        {result.events.map((ev) => (
                          <tr key={ev.id} className="hover:bg-slate-50/70">
                            <td className="py-2.5 px-3 whitespace-nowrap text-slate-500">
                              {formatDateTime(ev.occurred_at)}
                            </td>
                            <td className="py-2.5 px-3 whitespace-nowrap">
                              <div className="font-medium text-slate-800">{ev.hostname || ev.agent_id}</div>
                              <div className="text-[11px] text-slate-500">
                                {ev.username} ({ev.tty_name})
                              </div>
                            </td>
                            <td className="py-2.5 px-3 whitespace-nowrap">
                              <span
                                className={`px-1.5 py-0.5 rounded text-[10px] font-semibold border mr-1 ${severityBadgeClass(ev.severity)}`}
                              >
                                {ev.severity}
                              </span>
                              <span className="font-mono text-[11px] text-slate-600">{ev.event_type}</span>
                            </td>
                            <td className="py-2.5 px-3 font-mono text-slate-800 break-all max-w-xl">
                              <div>
                                {highlightPlain(`${ev.binary} ${ev.target}`.trim(), result.query)}
                              </div>
                              <div className="text-[11px] text-slate-500">
                                规则：{highlightPlain(ev.rule_id, result.query)} · {ev.source}
                              </div>
                            </td>
                            <td className="py-2.5 px-3 text-right whitespace-nowrap">
                              {ev.session_id ? (
                                <button
                                  onClick={() => openEventHit(ev)}
                                  className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-emerald-50 hover:bg-emerald-100 text-emerald-700 font-medium"
                                >
                                  <Play className="h-3 w-3" />
                                  {formatRelSec(ev.rel_sec)}
                                </button>
                              ) : (
                                <span className="text-slate-400">无关联录像</span>
                              )}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}
            </section>
          )}

          {/* 4. DB SQL Audit Hits */}
          {(scope === 'all' || scope === 'db') && (
            <section className="space-y-3">
              <div className="flex items-center justify-between">
                <h2 className="text-sm font-bold text-slate-800 flex items-center gap-2">
                  <Database className="h-4 w-4 text-amber-600" />
                  数据库 SQL 审计命中 ({result.db_logs_total})
                </h2>
                {scope === 'all' && result.db_logs_total > result.db_logs.length && (
                  <button
                    onClick={() => submitSearch(activeQ, 'db')}
                    className="text-xs text-indigo-600 hover:underline font-medium"
                  >
                    查看全部 {result.db_logs_total} 条 SQL 命中 →
                  </button>
                )}
              </div>

              {result.db_logs.length === 0 ? (
                <div className="bg-white rounded-xl border border-slate-200 py-6 text-center text-xs text-slate-400">
                  未在数据库 SQL 审计中命中 “{result.query}”
                </div>
              ) : (
                <div className="bg-white rounded-xl border border-slate-200 overflow-hidden shadow-2xs">
                  <div className="overflow-x-auto">
                    <table className="w-full text-left border-collapse text-xs">
                      <thead>
                        <tr className="bg-slate-50 text-[11px] uppercase text-slate-500 border-b border-slate-200">
                          <th className="py-2.5 px-3">时间</th>
                          <th className="py-2.5 px-3">数据库资产 / 操作者</th>
                          <th className="py-2.5 px-3">引擎 / 动作</th>
                          <th className="py-2.5 px-3">SQL / 命令语句</th>
                          <th className="py-2.5 px-3 text-right">耗时</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-100">
                        {result.db_logs.map((l) => (
                          <tr key={l.id} className="hover:bg-slate-50/70">
                            <td className="py-2.5 px-3 whitespace-nowrap text-slate-500">
                              {formatDateTime(l.executed_at)}
                            </td>
                            <td className="py-2.5 px-3 whitespace-nowrap">
                              <div className="font-medium text-slate-800">{l.asset_name || l.host}</div>
                              <div className="text-[11px] text-slate-500">
                                {l.web_username} · {l.host}
                              </div>
                            </td>
                            <td className="py-2.5 px-3 whitespace-nowrap">
                              <span className="px-1.5 py-0.5 rounded bg-slate-100 text-slate-700 font-mono uppercase text-[10px] mr-1">
                                {l.engine}
                              </span>
                              <span
                                className={`px-1.5 py-0.5 rounded text-[10px] font-semibold ${
                                  l.action === 'BLOCK'
                                    ? 'bg-rose-600 text-white'
                                    : l.action === 'ALERT'
                                      ? 'bg-amber-500 text-white'
                                      : 'bg-emerald-50 text-emerald-700'
                                }`}
                              >
                                {l.action}
                              </span>
                            </td>
                            <td className="py-2.5 px-3 font-mono text-slate-800 break-all max-w-xl">
                              {highlightPlain(l.statement, result.query)}
                            </td>
                            <td className="py-2.5 px-3 text-right whitespace-nowrap text-slate-500 font-mono">
                              {l.duration_ms} ms
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}
            </section>
          )}

          {/* Pagination for single-scope tab */}
          {scope !== 'all' && activeScopeTotal > pageSize && (
            <div className="flex items-center justify-between bg-white rounded-xl border border-slate-200 px-4 py-2.5 text-xs">
              <span className="text-slate-500">
                第 {page} / {totalPages} 页 · 共 {activeScopeTotal} 条匹配
              </span>
              <div className="flex items-center gap-1.5">
                <button
                  disabled={page <= 1}
                  onClick={() => setPage((p) => Math.max(1, p - 1))}
                  className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg border border-slate-200 hover:bg-slate-50 disabled:opacity-40"
                >
                  <ChevronLeft className="h-3.5 w-3.5" />
                  上一页
                </button>
                <button
                  disabled={page >= totalPages}
                  onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                  className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg border border-slate-200 hover:bg-slate-50 disabled:opacity-40"
                >
                  下一页
                  <ChevronRight className="h-3.5 w-3.5" />
                </button>
              </div>
            </div>
          )}
        </>
      )}

      {/* Empty prompt before first query */}
      {!result && !searching && (
        <div className="bg-white rounded-2xl border border-dashed border-slate-300 py-14 px-6 text-center space-y-2">
          <Search className="h-9 w-9 text-indigo-400 mx-auto" />
          <div className="text-sm font-semibold text-slate-800">输入关键词即可毫秒级跨全站检索</div>
          <p className="text-xs text-slate-500 max-w-lg mx-auto">
            支持一次性检索全部历史终端录像屏幕输出（eBPF TTY / WebSSH / SSH :2222 网关 / K8s Pod Exec）、SSH 命令审计、eBPF 内核拦截事件与数据库 SQL 语句，命中后点击按钮直接跳到录像对应秒数回放。
          </p>
        </div>
      )}

      {/* Direct In-Page Playback Modals */}
      {playback?.type === 'tty' && (
        <AsciinemaModal
          sessionId={playback.sessionId}
          initialSeek={playback.seek}
          initialKeyword={playback.keyword}
          initialTab={playback.tab}
          onClose={() => setPlayback(null)}
        />
      )}
      {playback?.type === 'ssh' && (
        <SSHAsciinemaModal
          sessionId={playback.sessionId}
          initialSeek={playback.seek}
          initialKeyword={playback.keyword}
          initialTab={playback.tab}
          onClose={() => setPlayback(null)}
        />
      )}
    </div>
  )
}
