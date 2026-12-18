import React, { useEffect, useMemo, useRef, useState } from 'react'
import * as AsciinemaPlayer from 'asciinema-player'
import 'asciinema-player/dist/bundle/asciinema-player.css'
import {
  Download,
  FileText,
  Gauge,
  Play,
  Search,
  ShieldAlert,
  Terminal,
  X,
} from 'lucide-react'
import { api } from '../api'
import type { SSHCommandLog, SSHSession, TranscriptLine } from '../types'
import { formatBytes, formatDateTime, formatDuration, formatRelSec } from '../utils/format'

interface Props {
  sessionId: number
  initialSeek?: number
  initialKeyword?: string
  initialTab?: 'commands' | 'transcript'
  onClose: () => void
}

function renderSSHHighlight(text: string, keyword: string) {
  const kw = keyword.trim()
  if (!kw) return text
  const lower = text.toLowerCase()
  const lowerKw = kw.toLowerCase()
  const parts: React.ReactNode[] = []
  let start = 0
  let idx = lower.indexOf(lowerKw, start)
  let key = 0
  while (idx !== -1) {
    if (idx > start) parts.push(text.slice(start, idx))
    parts.push(
      <mark key={key++} className="bg-amber-300 text-slate-950 rounded px-0.5 font-semibold">
        {text.slice(idx, idx + kw.length)}
      </mark>
    )
    start = idx + kw.length
    idx = lower.indexOf(lowerKw, start)
  }
  if (start < text.length) parts.push(text.slice(start))
  return parts.length > 0 ? parts : text
}

function riskBadge(level: string) {
  switch (level) {
    case 'CRITICAL':
      return 'bg-rose-100 text-rose-700 border-rose-200'
    case 'HIGH':
      return 'bg-orange-100 text-orange-700 border-orange-200'
    case 'MEDIUM':
      return 'bg-amber-100 text-amber-700 border-amber-200'
    default:
      return 'bg-slate-100 text-slate-600 border-slate-200'
  }
}

export function SSHAsciinemaModal({
  sessionId,
  initialSeek = 0,
  initialKeyword = '',
  initialTab,
  onClose,
}: Props) {
  const containerRef = useRef<HTMLDivElement | null>(null)
  const playerRef = useRef<AsciinemaPlayer.PlayerInstance | null>(null)

  const [session, setSession] = useState<SSHSession | null>(null)
  const [commands, setCommands] = useState<SSHCommandLog[]>([])
  const [transcript, setTranscript] = useState<TranscriptLine[]>([])
  const [castText, setCastText] = useState('')
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  const [speed, setSpeed] = useState(1)
  const [idleLimit, setIdleLimit] = useState(2)
  const [sideTab, setSideTab] = useState<'commands' | 'transcript'>(
    initialTab || (initialKeyword ? 'transcript' : 'commands')
  )
  const [searchTerm, setSearchTerm] = useState(initialKeyword)

  useEffect(() => {
    let cancelled = false
    setLoading(true)
    setError('')

    Promise.all([
      api.getSSHSession(sessionId),
      api.getSSHSessionCastText(sessionId),
      api.getSSHSessionTranscript(sessionId).catch(() => ({ lines: [] as TranscriptLine[] })),
    ])
      .then(([detail, cast, tr]) => {
        if (cancelled) return
        setSession(detail.session)
        setCommands(detail.commands || [])
        setCastText(cast)
        setTranscript(tr.lines || [])
        if (!initialTab && !initialKeyword && (detail.commands || []).length === 0) {
          setSideTab('transcript')
        }
      })
      .catch((err) => {
        if (!cancelled) {
          setError(err instanceof Error ? err.message : '加载 SSH 审计录像失败')
        }
      })
      .finally(() => {
        if (!cancelled) setLoading(false)
      })

    return () => {
      cancelled = true
    }
  }, [sessionId])

  useEffect(() => {
    if (!castText || !containerRef.current) return
    const container = containerRef.current
    container.innerHTML = ''

    const blobUrl = URL.createObjectURL(new Blob([castText], { type: 'text/plain;charset=utf-8' }))
    const player = AsciinemaPlayer.create(blobUrl, container, {
      autoPlay: true,
      preload: true,
      speed,
      idleTimeLimit: idleLimit > 0 ? idleLimit : undefined,
      startAt: initialSeek > 0 ? Math.max(0, initialSeek - 1.5) : 0,
      fit: 'width',
      theme: 'monokai',
      terminalFontFamily: "'JetBrains Mono', 'Noto Sans Mono CJK SC', ui-monospace, SFMono-Regular, monospace",
    })
    playerRef.current = player

    return () => {
      try {
        player.dispose()
      } catch {
        // ignore
      }
      URL.revokeObjectURL(blobUrl)
      playerRef.current = null
    }
  }, [castText, speed, idleLimit, initialSeek])

  const seekTo = (sec: number) => {
    if (!playerRef.current) return
    const target = Math.max(0, sec - 1.2)
    playerRef.current.seek(target)
    playerRef.current.play()
  }

  const filteredCommands = useMemo(() => {
    const q = searchTerm.trim().toLowerCase()
    if (!q) return commands
    return commands.filter(
      (c) =>
        c.command.toLowerCase().includes(q) ||
        c.matched_rule.toLowerCase().includes(q) ||
        c.risk_level.toLowerCase().includes(q)
    )
  }, [commands, searchTerm])

  const filteredTranscript = useMemo(() => {
    const q = searchTerm.trim().toLowerCase()
    if (!q) return transcript
    return transcript.filter((l) => l.text.toLowerCase().includes(q))
  }, [transcript, searchTerm])

  return (
    <div className="fixed inset-0 z-50 bg-slate-950/75 backdrop-blur-sm flex items-center justify-center p-3 sm:p-5">
      <div className="bg-white rounded-2xl shadow-2xl border border-slate-200 w-full max-w-[1440px] max-h-[92vh] flex flex-col overflow-hidden">
        {/* 头部 */}
        <div className="px-5 py-3.5 bg-slate-900 text-white flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3 min-w-0">
            <div className="h-9 w-9 rounded-lg bg-indigo-500/20 border border-indigo-400/30 flex items-center justify-center shrink-0">
              <Terminal className="h-5 w-5 text-indigo-300" />
            </div>
            <div className="min-w-0">
              <div className="text-sm font-semibold truncate">
                WebSSH 审计录像回放：{session ? `${session.asset_name} (${session.remote_user}@${session.host}:${session.port})` : `#${sessionId}`}
              </div>
              {session && (
                <div className="text-xs text-slate-400 flex flex-wrap items-center gap-x-3 gap-y-0.5 mt-0.5">
                  <span>平台用户: <strong className="text-slate-200">{session.web_username}</strong></span>
                  <span>来源 IP: {session.client_ip || '-'}</span>
                  <span>时长: {formatDuration(session.duration_sec)}</span>
                  <span>体积: {formatBytes(session.file_size)}</span>
                  <span>命令数: {session.command_count}</span>
                  <span>开始: {formatDateTime(session.started_at)}</span>
                </div>
              )}
            </div>
          </div>

          <div className="flex items-center gap-2">
            {session && (
              <button
                onClick={() => api.downloadSSHSessionCast(session.id, session.file_name || `ssh_${session.id}.cast.gz`)}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700"
              >
                <Download className="h-3.5 w-3.5" />
                下载 .cast.gz
              </button>
            )}
            <button
              onClick={onClose}
              className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800"
            >
              <X className="h-5 w-5" />
            </button>
          </div>
        </div>

        {/* 播放控制条 */}
        <div className="px-5 py-2.5 bg-slate-50 border-b border-slate-200 flex flex-wrap items-center justify-between gap-3 text-xs">
          <div className="flex flex-wrap items-center gap-3">
            <div className="flex items-center gap-1.5">
              <Gauge className="h-4 w-4 text-slate-500" />
              <span className="text-slate-600 font-medium">倍速:</span>
              {[1, 1.5, 2, 4].map((v) => (
                <button
                  key={v}
                  onClick={() => setSpeed(v)}
                  className={`px-2 py-0.5 rounded font-mono ${
                    speed === v ? 'bg-indigo-600 text-white' : 'bg-white border border-slate-200 text-slate-600 hover:bg-slate-100'
                  }`}
                >
                  {v}x
                </button>
              ))}
            </div>
            <div className="flex items-center gap-1.5">
              <span className="text-slate-600 font-medium">空闲跳过:</span>
              {[
                { label: '2秒', value: 2 },
                { label: '5秒', value: 5 },
                { label: '原始节奏', value: 0 },
              ].map((opt) => (
                <button
                  key={opt.value}
                  onClick={() => setIdleLimit(opt.value)}
                  className={`px-2 py-0.5 rounded ${
                    idleLimit === opt.value ? 'bg-indigo-600 text-white' : 'bg-white border border-slate-200 text-slate-600 hover:bg-slate-100'
                  }`}
                >
                  {opt.label}
                </button>
              ))}
            </div>
          </div>

          {session && session.danger_count > 0 && (
            <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full bg-rose-50 text-rose-700 border border-rose-200 font-medium">
              <ShieldAlert className="h-3.5 w-3.5" />
              含 {session.danger_count} 条高危/拦截命令
            </span>
          )}
        </div>

        {/* 主体：左侧播放器 + 右侧命令审计时间轴/全文检索 */}
        <div className="flex-1 min-h-0 flex flex-col lg:flex-row overflow-hidden">
          <div className="flex-1 min-w-0 bg-slate-950 p-4 overflow-y-auto flex items-center justify-center">
            {loading ? (
              <div className="text-sm text-slate-400">正在加载并解压 SSH 审计录像...</div>
            ) : error ? (
              <div className="max-w-md p-4 rounded-xl bg-rose-950/70 border border-rose-800 text-rose-200 text-sm">
                {error}
              </div>
            ) : (
              <div ref={containerRef} className="w-full" />
            )}
          </div>

          <div className="w-full lg:w-96 border-t lg:border-t-0 lg:border-l border-slate-200 bg-white flex flex-col max-h-72 lg:max-h-none">
            <div className="p-2.5 border-b border-slate-200 flex items-center gap-1 bg-slate-50">
              <button
                onClick={() => setSideTab('commands')}
                className={`flex-1 inline-flex items-center justify-center gap-1.5 py-1.5 px-2 rounded-lg text-xs font-medium ${
                  sideTab === 'commands' ? 'bg-white text-indigo-700 shadow-sm border border-slate-200' : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                <Terminal className="h-3.5 w-3.5" />
                命令时间轴 ({commands.length})
              </button>
              <button
                onClick={() => setSideTab('transcript')}
                className={`flex-1 inline-flex items-center justify-center gap-1.5 py-1.5 px-2 rounded-lg text-xs font-medium ${
                  sideTab === 'transcript' ? 'bg-white text-indigo-700 shadow-sm border border-slate-200' : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                <FileText className="h-3.5 w-3.5" />
                全文检索 ({transcript.length})
              </button>
            </div>

            <div className="p-2.5 border-b border-slate-100">
              <div className="relative">
                <Search className="h-3.5 w-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
                <input
                  value={searchTerm}
                  onChange={(e) => setSearchTerm(e.target.value)}
                  placeholder={sideTab === 'commands' ? '筛选命令 / 规则 ID...' : '搜索终端回显关键词...'}
                  className="w-full pl-8 pr-3 py-1.5 rounded-lg border border-slate-200 text-xs focus:outline-none focus:ring-2 focus:ring-indigo-500"
                />
              </div>
            </div>

            <div className="flex-1 overflow-y-auto p-2.5 space-y-2">
              {sideTab === 'commands' ? (
                filteredCommands.length === 0 ? (
                  <div className="text-xs text-slate-400 text-center py-8">暂无匹配的命令记录</div>
                ) : (
                  filteredCommands.map((cmd) => (
                    <button
                      key={cmd.id}
                      onClick={() => seekTo(cmd.rel_sec)}
                      className="w-full text-left p-2.5 rounded-lg border border-slate-200 hover:border-indigo-300 hover:bg-indigo-50/40 transition-colors group"
                    >
                      <div className="flex items-center justify-between gap-2 mb-1">
                        <div className="flex items-center gap-1.5">
                          <span className={`px-1.5 py-0.5 rounded text-[10px] font-semibold border ${riskBadge(cmd.risk_level)}`}>
                            {cmd.risk_level}
                          </span>
                          {cmd.action !== 'ALLOW' && (
                            <span
                              className={`px-1.5 py-0.5 rounded text-[10px] font-semibold ${
                                cmd.action === 'BLOCK' ? 'bg-rose-600 text-white' : 'bg-amber-500 text-white'
                              }`}
                            >
                              {cmd.action === 'BLOCK' ? '已拦截' : '告警'}
                            </span>
                          )}
                          {cmd.matched_rule && (
                            <span className="text-[10px] font-mono text-slate-500">{cmd.matched_rule}</span>
                          )}
                        </div>
                        <span className="inline-flex items-center gap-1 text-[11px] font-mono text-indigo-600 group-hover:underline">
                          <Play className="h-2.5 w-2.5" />
                          {formatRelSec(cmd.rel_sec)}
                        </span>
                      </div>
                      <div className="font-mono text-xs text-slate-800 break-all bg-slate-50 px-2 py-1 rounded border border-slate-100">
                        {renderSSHHighlight(cmd.command, searchTerm)}
                      </div>
                    </button>
                  ))
                )
              ) : filteredTranscript.length === 0 ? (
                <div className="text-xs text-slate-400 text-center py-8">暂无匹配的录像文本</div>
              ) : (
                <>
                  {initialSeek > 0 && (
                    <div className="mb-1.5 flex items-center justify-between gap-2 px-2.5 py-1.5 rounded-lg bg-amber-50 border border-amber-200 text-[11px] text-amber-800">
                      <span className="truncate">
                        已定位至 {formatRelSec(initialSeek)}
                        {initialKeyword ? ` · “${initialKeyword}”` : ''}
                      </span>
                      <button
                        onClick={() => seekTo(initialSeek)}
                        className="shrink-0 text-indigo-600 hover:underline font-semibold"
                      >
                        重新定位
                      </button>
                    </div>
                  )}
                  {filteredTranscript.slice(0, 400).map((line, i) => {
                    const isTarget = initialSeek > 0 && Math.abs(line.time - initialSeek) <= 1.0
                    return (
                      <button
                        key={i}
                        onClick={() => seekTo(line.time)}
                        className={`w-full text-left px-2.5 py-1.5 rounded-lg border transition-colors ${
                          isTarget
                            ? 'bg-indigo-50 border-indigo-300 shadow-xs'
                            : 'hover:bg-indigo-50 border-transparent hover:border-indigo-200'
                        }`}
                      >
                        <div className="text-[10px] font-mono text-indigo-600 mb-0.5">{formatRelSec(line.time)}</div>
                        <div className="font-mono text-xs text-slate-700 break-all line-clamp-2">
                          {renderSSHHighlight(line.text, searchTerm)}
                        </div>
                      </button>
                    )
                  })}
                </>
              )}
            </div>
          </div>
        </div>
      </div>
    </div>
  )
}
