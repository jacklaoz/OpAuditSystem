import React, { useEffect, useMemo, useRef, useState } from 'react'
import * as AsciinemaPlayer from 'asciinema-player'
import 'asciinema-player/dist/bundle/asciinema-player.css'
import {
  AlertTriangle,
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
import type { AuditEvent, TranscriptLine, TTYSession } from '../types'
import { formatBytes, formatDateTime, formatDuration, formatRelSec, severityBadgeClass } from '../utils/format'

interface Props {
  sessionId: number
  initialSeek?: number
  initialKeyword?: string
  initialTab?: 'events' | 'transcript'
  onClose: () => void
}

function renderHighlightedText(text: string, keyword: string) {
  const kw = keyword.trim()
  if (!kw) return text
  const lower = text.toLowerCase()
  const lowerKw = kw.toLowerCase()
  const parts: React.ReactNode[] = []
  let start = 0
  let idx = lower.indexOf(lowerKw, start)
  let key = 0
  while (idx !== -1) {
    if (idx > start) {
      parts.push(text.slice(start, idx))
    }
    parts.push(
      <mark key={key++} className="bg-amber-400/90 text-slate-950 rounded px-0.5 font-semibold">
        {text.slice(idx, idx + kw.length)}
      </mark>
    )
    start = idx + kw.length
    idx = lower.indexOf(lowerKw, start)
  }
  if (start < text.length) {
    parts.push(text.slice(start))
  }
  return parts.length > 0 ? parts : text
}

export function AsciinemaModal({
  sessionId,
  initialSeek = 0,
  initialKeyword = '',
  initialTab,
  onClose,
}: Props) {
  const containerRef = useRef<HTMLDivElement | null>(null)
  const playerRef = useRef<AsciinemaPlayer.PlayerInstance | null>(null)

  const [session, setSession] = useState<TTYSession | null>(null)
  const [events, setEvents] = useState<AuditEvent[]>([])
  const [transcript, setTranscript] = useState<TranscriptLine[]>([])
  const [castText, setCastText] = useState<string>('')
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  const [speed, setSpeed] = useState(1)
  const [idleLimit, setIdleLimit] = useState<number>(2)
  const [sideTab, setSideTab] = useState<'events' | 'transcript'>(
    initialTab || (initialKeyword ? 'transcript' : 'events')
  )
  const [searchTerm, setSearchTerm] = useState(initialKeyword)

  useEffect(() => {
    let cancelled = false
    setLoading(true)
    setError('')

    Promise.all([
      api.getSession(sessionId),
      api.getSessionCastText(sessionId),
      api.getSessionTranscript(sessionId).catch(() => ({ lines: [] as TranscriptLine[] })),
    ])
      .then(([detail, cast, tr]) => {
        if (cancelled) return
        setSession(detail.session)
        setEvents(detail.events || [])
        setCastText(cast)
        setTranscript(tr.lines || [])
        if (!initialTab && !initialKeyword && (detail.events || []).length === 0) {
          setSideTab('transcript')
        }
      })
      .catch((err) => {
        if (!cancelled) {
          setError(err instanceof Error ? err.message : '加载录像失败')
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
      terminalFontFamily: "'JetBrains Mono', ui-monospace, SFMono-Regular, monospace",
    })
    playerRef.current = player

    return () => {
      try {
        player.dispose()
      } catch {
        // ignore dispose errors
      }
      playerRef.current = null
      URL.revokeObjectURL(blobUrl)
    }
  }, [castText, speed, idleLimit, initialSeek])

  const seekTo = (sec: number) => {
    const target = Math.max(0, sec - 1.0)
    try {
      playerRef.current?.seek(target)
      playerRef.current?.play()
    } catch {
      // ignore
    }
  }

  const filteredLines = useMemo(() => {
    const kw = searchTerm.trim().toLowerCase()
    if (!kw) return transcript
    return transcript.filter((l) => l.text.toLowerCase().includes(kw))
  }, [transcript, searchTerm])

  const handleDownload = async () => {
    if (!session) return
    try {
      await api.downloadSessionCast(session.id, session.file_name)
    } catch (err) {
      alert(err instanceof Error ? err.message : '下载失败')
    }
  }

  return (
    <div className="fixed inset-0 z-50 bg-slate-950/80 backdrop-blur-sm flex items-center justify-center p-3 sm:p-6">
      <div className="bg-slate-900 text-slate-100 rounded-2xl shadow-2xl border border-slate-700/80 w-full max-w-[1440px] max-h-[92vh] flex flex-col overflow-hidden">
        {/* Top bar */}
        <div className="px-5 py-3.5 bg-slate-950 border-b border-slate-800 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3 min-w-0">
            <div className="flex items-center gap-1.5">
              <span className="h-3 w-3 rounded-full bg-rose-500" />
              <span className="h-3 w-3 rounded-full bg-amber-400" />
              <span className="h-3 w-3 rounded-full bg-emerald-500" />
            </div>
            <Terminal className="h-4 w-4 text-indigo-400 shrink-0" />
            <div className="min-w-0">
              <div className="text-sm font-semibold text-white truncate">
                {session
                  ? `${session.username} (${session.tty_name}) · ${session.file_name}`
                  : `终端录像回放 #${sessionId}`}
              </div>
              {session && (
                <div className="text-xs text-slate-400 flex flex-wrap items-center gap-x-3 gap-y-0.5">
                  <span>开始：{formatDateTime(session.started_at)}</span>
                  <span>时长：{formatDuration(session.duration_sec)}</span>
                  <span>大小：{formatBytes(session.file_size)}</span>
                  <span>MntNS：{session.mnt_ns_inum}</span>
                  <span>LoginUID：{session.login_uid}</span>
                </div>
              )}
            </div>
          </div>

          <div className="flex items-center gap-2">
            {/* Speed */}
            <div className="flex items-center gap-1 bg-slate-800 rounded-lg px-2 py-1 text-xs border border-slate-700">
              <Gauge className="h-3.5 w-3.5 text-slate-400" />
              {[0.5, 1, 2, 4].map((s) => (
                <button
                  key={s}
                  onClick={() => setSpeed(s)}
                  className={`px-1.5 py-0.5 rounded font-mono transition-colors ${
                    speed === s ? 'bg-indigo-600 text-white' : 'text-slate-300 hover:bg-slate-700'
                  }`}
                >
                  {s}x
                </button>
              ))}
            </div>

            <button
              onClick={() => setIdleLimit((v) => (v > 0 ? 0 : 2))}
              className={`px-2.5 py-1.5 rounded-lg text-xs font-medium border transition-colors ${
                idleLimit > 0
                  ? 'bg-indigo-600/20 border-indigo-500/40 text-indigo-300'
                  : 'bg-slate-800 border-slate-700 text-slate-300 hover:bg-slate-700'
              }`}
              title="跳过超过 2 秒的空闲停顿"
            >
              {idleLimit > 0 ? '空闲压缩: 2s' : '原速空闲'}
            </button>

            <button
              onClick={handleDownload}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200"
            >
              <Download className="h-3.5 w-3.5" />
              下载 .cast.gz
            </button>

            <button
              onClick={onClose}
              className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800"
            >
              <X className="h-5 w-5" />
            </button>
          </div>
        </div>

        {/* Body: Left Player + Right Timeline/Transcript */}
        <div className="flex-1 flex flex-col lg:flex-row min-h-0 overflow-hidden">
          {/* Player Viewport */}
          <div className="flex-1 bg-[#0b0f17] p-4 flex flex-col justify-center overflow-auto min-h-[360px]">
            {loading && (
              <div className="text-center text-slate-400 py-20 text-sm">正在解压并加载终端录像...</div>
            )}
            {error && (
              <div className="max-w-md mx-auto p-4 rounded-xl bg-rose-950/60 border border-rose-800 text-rose-200 text-sm flex items-center gap-2">
                <AlertTriangle className="h-5 w-5 shrink-0 text-rose-400" />
                <span>{error}</span>
              </div>
            )}
            {!loading && !error && <div ref={containerRef} className="w-full" />}
          </div>

          {/* Right Sidebar: Security Event Markers & Full-Text Transcript Search */}
          <div className="w-full lg:w-96 bg-slate-900 border-t lg:border-t-0 lg:border-l border-slate-800 flex flex-col min-h-[260px] max-h-[45vh] lg:max-h-none">
            <div className="flex border-b border-slate-800">
              <button
                onClick={() => setSideTab('events')}
                className={`flex-1 py-3 text-xs font-semibold flex items-center justify-center gap-1.5 border-b-2 transition-colors ${
                  sideTab === 'events'
                    ? 'border-indigo-500 text-white bg-slate-800/50'
                    : 'border-transparent text-slate-400 hover:text-slate-200'
                }`}
              >
                <ShieldAlert className="h-3.5 w-3.5" />
                安全事件定位 ({events.length})
              </button>
              <button
                onClick={() => setSideTab('transcript')}
                className={`flex-1 py-3 text-xs font-semibold flex items-center justify-center gap-1.5 border-b-2 transition-colors ${
                  sideTab === 'transcript'
                    ? 'border-indigo-500 text-white bg-slate-800/50'
                    : 'border-transparent text-slate-400 hover:text-slate-200'
                }`}
              >
                <FileText className="h-3.5 w-3.5" />
                录像文本检索 ({transcript.length})
              </button>
            </div>

            {sideTab === 'events' ? (
              <div className="flex-1 overflow-y-auto p-3 space-y-2.5">
                {events.length === 0 ? (
                  <div className="text-center text-slate-500 text-xs py-10">
                    本次终端会话未触发高危阻断或告警事件
                  </div>
                ) : (
                  events.map((ev) => (
                    <button
                      key={ev.id}
                      onClick={() => seekTo(ev.rel_sec)}
                      className="w-full text-left p-3 rounded-xl bg-slate-800/70 hover:bg-slate-800 border border-slate-700/70 hover:border-indigo-500/60 transition-all group"
                    >
                      <div className="flex items-center justify-between gap-2 mb-1.5">
                        <span className="inline-flex items-center gap-1 text-xs font-mono text-indigo-300 group-hover:text-indigo-200">
                          <Play className="h-3 w-3 fill-current" />
                          {formatRelSec(ev.rel_sec)}
                        </span>
                        <div className="flex items-center gap-1.5">
                          <span
                            className={`px-1.5 py-0.5 rounded text-[10px] font-semibold ${
                              ev.event_type === 'BLOCKED'
                                ? 'bg-rose-500/20 text-rose-300 border border-rose-500/30'
                                : 'bg-amber-500/20 text-amber-300 border border-amber-500/30'
                            }`}
                          >
                            {ev.event_type}
                          </span>
                          <span className={`px-1.5 py-0.5 rounded text-[10px] font-semibold ${severityBadgeClass(ev.severity)}`}>
                            {ev.severity}
                          </span>
                        </div>
                      </div>
                      <div className="text-xs font-mono text-white truncate">
                        {ev.binary} {ev.target}
                      </div>
                      <div className="mt-1 flex items-center justify-between text-[11px] text-slate-400">
                        <span className="font-mono">{ev.rule_id}</span>
                        <span className="truncate ml-2">{ev.source}</span>
                      </div>
                    </button>
                  ))
                )}
              </div>
            ) : (
              <div className="flex-1 flex flex-col min-h-0">
                <div className="p-2.5 border-b border-slate-800">
                  <div className="relative">
                    <Search className="h-3.5 w-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
                    <input
                      type="text"
                      value={searchTerm}
                      onChange={(e) => setSearchTerm(e.target.value)}
                      placeholder="搜索录像中的命令或输出..."
                      className="w-full pl-8 pr-3 py-1.5 rounded-lg bg-slate-800 border border-slate-700 text-xs text-slate-100 placeholder:text-slate-500 focus:outline-none focus:ring-1 focus:ring-indigo-500"
                    />
                  </div>
                  {initialSeek > 0 && (
                    <div className="mt-2 flex items-center justify-between gap-2 px-2 py-1 rounded bg-amber-500/15 border border-amber-500/30 text-[11px] text-amber-200">
                      <span className="truncate">
                        已定位至 {formatRelSec(initialSeek)}
                        {initialKeyword ? ` · “${initialKeyword}”` : ''}
                      </span>
                      <button
                        onClick={() => seekTo(initialSeek)}
                        className="shrink-0 text-amber-300 hover:text-white underline font-medium"
                      >
                        重跳
                      </button>
                    </div>
                  )}
                </div>
                <div className="flex-1 overflow-y-auto p-2 space-y-1 font-mono text-[11px]">
                  {filteredLines.length === 0 ? (
                    <div className="text-center text-slate-500 py-8 font-sans text-xs">无匹配文本</div>
                  ) : (
                    filteredLines.map((line, i) => {
                      const isTarget = initialSeek > 0 && Math.abs(line.time - initialSeek) <= 1.0
                      return (
                        <button
                          key={i}
                          onClick={() => seekTo(line.time)}
                          className={`w-full text-left px-2 py-1.5 rounded flex items-start gap-2 transition-colors ${
                            isTarget
                              ? 'bg-indigo-600/30 border border-indigo-400/50'
                              : 'hover:bg-slate-800 border border-transparent'
                          }`}
                        >
                          <span className="text-indigo-400 shrink-0">{formatRelSec(line.time)}</span>
                          <span className="text-slate-200 break-all">
                            {renderHighlightedText(line.text, searchTerm)}
                          </span>
                        </button>
                      )
                    })
                  )}
                </div>
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  )
}
