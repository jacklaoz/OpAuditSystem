import { useCallback, useEffect, useRef, useState } from 'react'
import { Terminal as XTerm } from '@xterm/xterm'
import { FitAddon } from '@xterm/addon-fit'
import { WebLinksAddon } from '@xterm/addon-web-links'
import '@xterm/xterm/css/xterm.css'
import {
  AlertTriangle,
  Check,
  ChevronDown,
  Eye,
  Film,
  FolderOpen,
  Maximize2,
  Minimize2,
  Moon,
  Palette,
  Power,
  RefreshCw,
  ShieldCheck,
  Sun,
  Type,
} from 'lucide-react'
import { formatBytes } from '../utils/format'
import { SFTPDrawer } from './SFTPDrawer'
import { TerminalWatermark } from './TerminalWatermark'
import {
  DARK_TERMINAL_THEMES,
  LIGHT_TERMINAL_THEMES,
  TERMINAL_THEME_MAP,
  type TerminalThemeKey,
} from '../utils/terminalThemes'

export type TerminalConnState = 'connecting' | 'connected' | 'closed' | 'kicked' | 'error'

export interface TerminalTabItem {
  id: string
  ticket: string
  assetId?: number
  assetName: string
  host: string
  port: number
  remoteUser: string
  readonly?: boolean
  watchSessionUid?: string
  state: TerminalConnState
  sessionUid?: string
  sessionId?: number
}

interface AuditNotice {
  id: number
  command: string
  riskLevel: string
  action: string
  ruleId: string
  message: string
}

type FontPresetKey = 'jetbrains' | 'firacode' | 'system'

const FONT_SIZE_KEY = 'ebpf_webssh_font_size'
const FONT_FAMILY_KEY = 'ebpf_webssh_font_family'
const THEME_KEY = 'ebpf_webssh_theme'
const DEFAULT_FONT_SIZE = 15
const MIN_FONT_SIZE = 11
const MAX_FONT_SIZE = 28

const FONT_PRESETS: Record<FontPresetKey, { label: string; family: string }> = {
  jetbrains: {
    label: 'JetBrains Mono',
    family:
      "'JetBrains Mono', 'Sarasa Term SC Nerd', 'Noto Sans Mono CJK SC', 'PingFang SC', 'Microsoft YaHei', ui-monospace, monospace",
  },
  firacode: {
    label: 'Fira Code',
    family:
      "'Fira Code', 'Sarasa Term SC Nerd', 'Noto Sans Mono CJK SC', 'PingFang SC', 'Microsoft YaHei', ui-monospace, monospace",
  },
  system: {
    label: '系统等宽',
    family:
      "'Cascadia Mono', 'SF Mono', Menlo, Consolas, 'Sarasa Term SC Nerd', 'Noto Sans Mono CJK SC', monospace",
  },
}

function loadSavedFontSize(): number {
  try {
    const raw = localStorage.getItem(FONT_SIZE_KEY)
    const n = raw ? parseInt(raw, 10) : NaN
    if (!Number.isNaN(n) && n >= MIN_FONT_SIZE && n <= MAX_FONT_SIZE) {
      return n
    }
  } catch {
    // ignore
  }
  return DEFAULT_FONT_SIZE
}

function loadSavedFontKey(): FontPresetKey {
  try {
    const raw = localStorage.getItem(FONT_FAMILY_KEY) as FontPresetKey | null
    if (raw && raw in FONT_PRESETS) {
      return raw
    }
  } catch {
    // ignore
  }
  return 'jetbrains'
}

function loadSavedThemeKey(): TerminalThemeKey {
  try {
    const raw = localStorage.getItem(THEME_KEY) as TerminalThemeKey | null
    if (raw && raw in TERMINAL_THEME_MAP) {
      return raw
    }
  } catch {
    // ignore
  }
  return 'github-dark'
}

interface Props {
  tab: TerminalTabItem
  active: boolean
  fullscreen: boolean
  sidebarCollapsed: boolean
  watermarkEnabled?: boolean
  watermarkText?: string
  webUsername?: string
  clientIP?: string
  onToggleFullscreen: () => void
  onStateChange: (tabId: string, state: TerminalConnState, meta?: { sessionUid?: string; sessionId?: number }) => void
  onReconnect?: (tab: TerminalTabItem) => void
  onPreviewRecording?: (sessionId: number) => void
  onCloseTab: (tabId: string) => void
}

export function WebSSHTerminal({
  tab,
  active,
  fullscreen,
  sidebarCollapsed,
  watermarkEnabled = true,
  watermarkText = 'OpAudit',
  webUsername = '',
  clientIP = '',
  onToggleFullscreen,
  onStateChange,
  onReconnect,
  onPreviewRecording,
  onCloseTab,
}: Props) {
  const hostElRef = useRef<HTMLDivElement | null>(null)
  const termWrapRef = useRef<HTMLDivElement | null>(null)
  const termRef = useRef<XTerm | null>(null)
  const fitRef = useRef<FitAddon | null>(null)
  const wsRef = useRef<WebSocket | null>(null)
  const hudTimerRef = useRef<number | null>(null)
  const onStateRef = useRef(onStateChange)
  onStateRef.current = onStateChange

  const [connState, setConnState] = useState<TerminalConnState>('connecting')
  const [statusMsg, setStatusMsg] = useState('正在建立安全加密隧道...')
  const [fontSize, setFontSize] = useState<number>(loadSavedFontSize)
  const [fontKey, setFontKey] = useState<FontPresetKey>(loadSavedFontKey)
  const [themeKey, setThemeKey] = useState<TerminalThemeKey>(loadSavedThemeKey)
  const [themeMenuOpen, setThemeMenuOpen] = useState(false)
  const [sftpOpen, setSftpOpen] = useState(false)
  const themeMenuRef = useRef<HTMLDivElement | null>(null)
  const [fontHud, setFontHud] = useState<string>('')
  const [blockDangerous, setBlockDangerous] = useState(true)
  const [auditNotice, setAuditNotice] = useState<AuditNotice | null>(null)
  const [recStats, setRecStats] = useState<{ cmdCount: number; outputBytes: number }>({
    cmdCount: 0,
    outputBytes: 0,
  })

  const showFontHud = useCallback((msg: string) => {
    setFontHud(msg)
    if (hudTimerRef.current !== null) {
      window.clearTimeout(hudTimerRef.current)
    }
    hudTimerRef.current = window.setTimeout(() => {
      setFontHud('')
    }, 1300)
  }, [])

  const applyFontSizeDelta = useCallback(
    (delta: number) => {
      setFontSize((prev) => {
        const next = Math.min(MAX_FONT_SIZE, Math.max(MIN_FONT_SIZE, prev + delta))
        if (next !== prev) {
          try {
            localStorage.setItem(FONT_SIZE_KEY, String(next))
          } catch {
            // ignore
          }
          showFontHud(`字体大小：${next}px`)
        }
        return next
      })
    },
    [showFontHud]
  )

  const resetFontSize = useCallback(() => {
    setFontSize(DEFAULT_FONT_SIZE)
    try {
      localStorage.setItem(FONT_SIZE_KEY, String(DEFAULT_FONT_SIZE))
    } catch {
      // ignore
    }
    showFontHud(`已恢复默认字号：${DEFAULT_FONT_SIZE}px`)
  }, [showFontHud])

  const changeFontPreset = useCallback(
    (nextKey: FontPresetKey) => {
      setFontKey(nextKey)
      try {
        localStorage.setItem(FONT_FAMILY_KEY, nextKey)
      } catch {
        // ignore
      }
      showFontHud(`字体已切换：${FONT_PRESETS[nextKey].label}`)
    },
    [showFontHud]
  )

  const changeThemePreset = useCallback(
    (nextKey: TerminalThemeKey) => {
      setThemeKey(nextKey)
      setThemeMenuOpen(false)
      try {
        localStorage.setItem(THEME_KEY, nextKey)
      } catch {
        // ignore
      }
      const preset = TERMINAL_THEME_MAP[nextKey]
      showFontHud(`配色已切换：${preset.name}（${preset.tag}）`)
      if (!tab.readonly) {
        termRef.current?.focus()
      }
    },
    [showFontHud, tab.readonly]
  )

  useEffect(() => {
    if (!themeMenuOpen) return
    const onDown = (e: MouseEvent) => {
      if (themeMenuRef.current && !themeMenuRef.current.contains(e.target as Node)) {
        setThemeMenuOpen(false)
      }
    }
    document.addEventListener('mousedown', onDown)
    return () => document.removeEventListener('mousedown', onDown)
  }, [themeMenuOpen])

  const sendResize = useCallback(() => {
    const term = termRef.current
    const fit = fitRef.current
    const ws = wsRef.current
    if (!term || !fit) return
    try {
      fit.fit()
      if (ws && ws.readyState === WebSocket.OPEN && term.cols > 0 && term.rows > 0) {
        ws.send(JSON.stringify({ type: 'resize', cols: term.cols, rows: term.rows }))
      }
    } catch {
      // 容器未可见时忽略 fit 异常
    }
  }, [])

  useEffect(() => {
    const el = hostElRef.current
    if (!el) return

    const term = new XTerm({
      cursorBlink: !tab.readonly,
      cursorStyle: 'bar',
      cursorWidth: 2,
      disableStdin: Boolean(tab.readonly),
      fontSize,
      fontWeight: '400',
      fontWeightBold: '600',
      lineHeight: 1.32,
      letterSpacing: 0.2,
      scrollback: 8000,
      fontFamily: FONT_PRESETS[fontKey].family,
      theme: TERMINAL_THEME_MAP[themeKey].theme,
    })

    // 拦截 Ctrl/Cmd + (+ / - / 0) 快捷键专门用于调整终端字号，避免触发浏览器整页缩放或泄露字符到远端
    term.attachCustomKeyEventHandler((ev) => {
      if (ev.type !== 'keydown') return true
      const mod = ev.ctrlKey || ev.metaKey
      if (!mod || ev.altKey) return true

      if (ev.key === '=' || ev.key === '+' || ev.code === 'NumpadAdd') {
        ev.preventDefault()
        applyFontSizeDelta(1)
        return false
      }
      if (ev.key === '-' || ev.key === '_' || ev.code === 'NumpadSubtract') {
        ev.preventDefault()
        applyFontSizeDelta(-1)
        return false
      }
      if (ev.key === '0' || ev.code === 'Numpad0') {
        ev.preventDefault()
        resetFontSize()
        return false
      }
      return true
    })

    const fit = new FitAddon()
    const links = new WebLinksAddon()
    term.loadAddon(fit)
    term.loadAddon(links)
    term.open(el)
    termRef.current = term
    fitRef.current = fit

    // 等待内嵌 JetBrains Mono / Fira Code WebFont 加载完成后刷新字形度量并重算行列
    if (document.fonts && document.fonts.ready) {
      document.fonts.ready.then(() => {
        if (termRef.current === term) {
          try {
            term.clearTextureAtlas()
          } catch {
            // ignore
          }
          sendResize()
        }
      })
    }

    setTimeout(() => {
      sendResize()
    }, 30)

    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:'
    const wsUrl = `${proto}//${window.location.host}/api/v1/ssh/ws?ticket=${encodeURIComponent(tab.ticket)}`
    const ws = new WebSocket(wsUrl)
    wsRef.current = ws

    let pingTimer: number | null = null

    ws.onopen = () => {
      sendResize()
      pingTimer = window.setInterval(() => {
        if (ws.readyState === WebSocket.OPEN) {
          ws.send(JSON.stringify({ type: 'ping' }))
        }
      }, 25000)
    }

    ws.onmessage = (ev) => {
      try {
        const msg = JSON.parse(ev.data)
        switch (msg.type) {
          case 'output':
            if (typeof msg.data === 'string') {
              term.write(msg.data)
            }
            break
          case 'meta':
            if (typeof msg.block_dangerous === 'boolean') {
              setBlockDangerous(msg.block_dangerous)
            }
            onStateRef.current(tab.id, 'connected', {
              sessionUid: msg.session_uid,
              sessionId: msg.session_id,
            })
            break
          case 'rec_stats':
            setRecStats({
              cmdCount: Number(msg.command_count || 0),
              outputBytes: Number(msg.output_bytes || 0),
            })
            break
          case 'status': {
            const st = (msg.state || 'closed') as TerminalConnState
            setConnState(st)
            if (msg.message) setStatusMsg(msg.message)
            onStateRef.current(tab.id, st)
            if (st === 'connected' && !tab.readonly) {
              term.focus()
            } else if (st === 'error') {
              term.writeln(`\r\n\x1b[31m[SSH 错误] ${msg.message || '连接失败'}\x1b[0m`)
            } else if (st === 'closed') {
              term.writeln(`\r\n\x1b[33m[连接已断开] ${msg.message || '会话已结束'}\x1b[0m`)
            }
            break
          }
          case 'audit':
            setAuditNotice({
              id: Date.now(),
              command: msg.command || '',
              riskLevel: msg.risk_level || 'HIGH',
              action: msg.action || 'ALERT',
              ruleId: msg.rule_id || '',
              message: msg.message || '',
            })
            break
          default:
            break
        }
      } catch {
        // ignore malformed frames
      }
    }

    ws.onerror = () => {
      setConnState((prev) => (prev === 'closed' || prev === 'kicked' ? prev : 'error'))
      setStatusMsg('WebSocket 通信异常')
    }

    ws.onclose = () => {
      if (pingTimer !== null) {
        window.clearInterval(pingTimer)
        pingTimer = null
      }
      setConnState((prev) => {
        if (prev === 'kicked' || prev === 'error') return prev
        onStateRef.current(tab.id, 'closed')
        return 'closed'
      })
    }

    const inputDisp = term.onData((data) => {
      if (tab.readonly) return
      if (ws.readyState === WebSocket.OPEN) {
        ws.send(JSON.stringify({ type: 'input', data }))
      }
    })

    const ro = new ResizeObserver(() => {
      sendResize()
    })
    ro.observe(el)

    const onWinResize = () => sendResize()
    window.addEventListener('resize', onWinResize)

    return () => {
      if (pingTimer !== null) window.clearInterval(pingTimer)
      if (hudTimerRef.current !== null) window.clearTimeout(hudTimerRef.current)
      window.removeEventListener('resize', onWinResize)
      ro.disconnect()
      inputDisp.dispose()
      try {
        ws.close()
      } catch {
        // ignore
      }
      term.dispose()
      termRef.current = null
      fitRef.current = null
      wsRef.current = null
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tab.ticket])

  // 支持 Ctrl + 鼠标滚轮直接放大/缩小终端字体
  useEffect(() => {
    const wrap = termWrapRef.current
    if (!wrap) return
    const onWheel = (e: WheelEvent) => {
      if (!e.ctrlKey && !e.metaKey) return
      e.preventDefault()
      if (e.deltaY < 0) {
        applyFontSizeDelta(1)
      } else if (e.deltaY > 0) {
        applyFontSizeDelta(-1)
      }
    }
    wrap.addEventListener('wheel', onWheel, { passive: false })
    return () => wrap.removeEventListener('wheel', onWheel)
  }, [applyFontSizeDelta])

  // 切换标签、隐藏/展开左侧菜单、全屏或展开/收起 SFTP 抽屉后重新适配终端行列并聚焦
  useEffect(() => {
    if (!active) return
    const timer = window.setTimeout(() => {
      sendResize()
      if (!tab.readonly && connState === 'connected' && !sftpOpen) {
        termRef.current?.focus()
      }
    }, 60)
    return () => window.clearTimeout(timer)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [active, fullscreen, sidebarCollapsed, sftpOpen])

  // 动态调整终端字体、字号、配色主题并同步远端 PTY 行列
  useEffect(() => {
    const term = termRef.current
    if (!term) return
    term.options.fontSize = fontSize
    term.options.fontFamily = FONT_PRESETS[fontKey].family
    term.options.theme = TERMINAL_THEME_MAP[themeKey].theme
    try {
      term.clearTextureAtlas()
    } catch {
      // ignore
    }
    sendResize()
  }, [fontSize, fontKey, themeKey, sendResize])

  const handleDisconnect = () => {
    if (wsRef.current && wsRef.current.readyState === WebSocket.OPEN) {
      wsRef.current.close()
    }
  }

  const stateBadge = () => {
    switch (connState) {
      case 'connected':
        return (
          <span className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-300">
            <span className="h-2 w-2 rounded-full bg-emerald-400 animate-pulse" />
            {tab.readonly ? '只读旁观中' : '已连接'}
          </span>
        )
      case 'connecting':
        return (
          <span className="inline-flex items-center gap-1.5 text-xs font-medium text-sky-300">
            <span className="h-2 w-2 rounded-full bg-sky-400 animate-ping" />
            连接中...
          </span>
        )
      case 'kicked':
        return (
          <span className="inline-flex items-center gap-1.5 text-xs font-medium text-rose-300">
            <span className="h-2 w-2 rounded-full bg-rose-500" />
            已被强制断开
          </span>
        )
      case 'error':
        return (
          <span className="inline-flex items-center gap-1.5 text-xs font-medium text-rose-300">
            <span className="h-2 w-2 rounded-full bg-rose-500" />
            连接失败
          </span>
        )
      default:
        return (
          <span className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-400">
            <span className="h-2 w-2 rounded-full bg-slate-500" />
            已断开
          </span>
        )
    }
  }

  const activeTheme = TERMINAL_THEME_MAP[themeKey]

  return (
    <div
      className={`${active ? 'flex' : 'hidden'} flex-col flex-1 min-h-0 w-full`}
      style={{ backgroundColor: activeTheme.theme.background }}
    >
      {/* 会话状态、字体字号与实时录像控制条 */}
      <div className="px-3 py-1.5 bg-slate-900 border-b border-slate-800 flex flex-wrap items-center justify-between gap-2 text-xs shrink-0">
        <div className="flex flex-wrap items-center gap-2.5 min-w-0">
          {stateBadge()}
          <span className="font-mono text-slate-200 truncate">
            {tab.remoteUser}@{tab.host}:{tab.port}
          </span>
          {tab.readonly ? (
            <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-amber-500/20 text-amber-300 border border-amber-500/30">
              <Eye className="h-3 w-3" />
              只读实时监控
            </span>
          ) : (
            <>
              <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded bg-rose-500/20 text-rose-200 border border-rose-500/30 font-medium">
                <span className="h-1.5 w-1.5 rounded-full bg-rose-400 animate-pulse" />
                REC 录像已全开
                {(recStats.cmdCount > 0 || recStats.outputBytes > 0) && (
                  <span className="font-mono text-[11px] text-rose-300/90">
                    · {recStats.cmdCount} 命令 / {formatBytes(recStats.outputBytes)}
                  </span>
                )}
              </span>
              {blockDangerous && (
                <span className="hidden xl:inline-flex items-center gap-1 px-2 py-0.5 rounded bg-emerald-500/15 text-emerald-300 border border-emerald-500/30">
                  <ShieldCheck className="h-3 w-3" />
                  高危拦截护航
                </span>
              )}
            </>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          {!tab.readonly && connState === 'connected' && tab.sessionUid && (
            <button
              type="button"
              onClick={() => setSftpOpen((v) => !v)}
              className={`inline-flex items-center gap-1 px-2 py-1 rounded border font-medium transition-colors ${
                sftpOpen
                  ? 'bg-indigo-600 text-white border-indigo-500'
                  : 'bg-slate-800 hover:bg-slate-700 text-slate-200 border-slate-700'
              }`}
              title="打开/收起 SFTP 侧边文件管理器（支持拖拽上传与文件审计）"
            >
              <FolderOpen className="h-3 w-3 text-amber-400" />
              <span>SFTP 文件</span>
            </button>
          )}
          {!tab.readonly && tab.sessionId && onPreviewRecording && (
            <button
              type="button"
              onClick={() => onPreviewRecording(tab.sessionId!)}
              className="inline-flex items-center gap-1 px-2 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700"
              title="实时回放当前会话已录制内容"
            >
              <Film className="h-3 w-3 text-indigo-400" />
              <span className="hidden sm:inline">实时回放</span>
            </button>
          )}

          {/* 16 种终端配色选择器：暗色 8 种 + 亮色 8 种 */}
          <div ref={themeMenuRef} className="relative">
            <button
              type="button"
              onClick={() => setThemeMenuOpen((v) => !v)}
              title="切换终端背景配色（暗色 8 种 + 亮色 8 种）"
              className="inline-flex items-center gap-1.5 px-2 py-1 rounded-md bg-slate-950/90 hover:bg-slate-800 text-slate-200 border border-slate-700/80"
            >
              <Palette className="h-3 w-3 text-violet-400" />
              <span
                className="h-2.5 w-2.5 rounded-full border border-slate-400/70 shrink-0"
                style={{ backgroundColor: activeTheme.swatches[0] }}
              />
              <span className="hidden lg:inline text-[11px]">{activeTheme.name}</span>
              <ChevronDown className="h-3 w-3 text-slate-400" />
            </button>

            {themeMenuOpen && (
              <div className="absolute right-0 mt-1.5 w-[440px] max-w-[calc(100vw-24px)] rounded-xl bg-slate-900 border border-slate-700 shadow-2xl p-2.5 z-50">
                <div className="px-1.5 pb-1.5 text-[11px] font-medium text-slate-400 flex items-center justify-between border-b border-slate-800 mb-2">
                  <span>终端背景配色（暗色 8 种 · 亮色 8 种）</span>
                  <span className="text-[10px] text-slate-500">自动记忆</span>
                </div>
                <div className="grid grid-cols-2 gap-2.5 max-h-[420px] overflow-y-auto">
                  {/* 左列：暗色风格 (8) */}
                  <div>
                    <div className="px-2 py-1 mb-1 text-[11px] font-semibold text-indigo-300 flex items-center gap-1">
                      <Moon className="h-3 w-3" />
                      <span>暗色风格 ({DARK_TERMINAL_THEMES.length})</span>
                    </div>
                    <div className="space-y-1">
                      {DARK_TERMINAL_THEMES.map((item) => {
                        const selected = item.key === themeKey
                        return (
                          <button
                            key={item.key}
                            type="button"
                            onClick={() => changeThemePreset(item.key)}
                            className={`w-full flex items-center justify-between gap-1.5 px-2 py-1.5 rounded-lg text-left transition-colors ${
                              selected
                                ? 'bg-indigo-600/25 border border-indigo-500/60 text-white'
                                : 'hover:bg-slate-800/90 border border-transparent text-slate-200'
                            }`}
                          >
                            <div className="flex items-center gap-2 min-w-0">
                              <span
                                className="h-5 w-7 rounded border border-slate-500/50 flex items-center justify-center gap-0.5 px-0.5 shrink-0"
                                style={{ backgroundColor: item.swatches[0] }}
                              >
                                <span className="h-1.5 w-1.5 rounded-full" style={{ backgroundColor: item.swatches[1] }} />
                                <span className="h-1.5 w-1.5 rounded-full" style={{ backgroundColor: item.swatches[2] }} />
                                <span className="h-1.5 w-1.5 rounded-full" style={{ backgroundColor: item.swatches[3] }} />
                              </span>
                              <div className="min-w-0">
                                <div className="text-[11px] font-medium truncate">{item.name}</div>
                                <div className="text-[10px] text-slate-400 truncate">{item.tag}</div>
                              </div>
                            </div>
                            {selected && <Check className="h-3.5 w-3.5 text-indigo-400 shrink-0" />}
                          </button>
                        )
                      })}
                    </div>
                  </div>

                  {/* 右列：亮色风格 (8) */}
                  <div className="border-l border-slate-800 pl-2.5">
                    <div className="px-2 py-1 mb-1 text-[11px] font-semibold text-amber-300 flex items-center gap-1">
                      <Sun className="h-3 w-3" />
                      <span>亮色风格 ({LIGHT_TERMINAL_THEMES.length})</span>
                    </div>
                    <div className="space-y-1">
                      {LIGHT_TERMINAL_THEMES.map((item) => {
                        const selected = item.key === themeKey
                        return (
                          <button
                            key={item.key}
                            type="button"
                            onClick={() => changeThemePreset(item.key)}
                            className={`w-full flex items-center justify-between gap-1.5 px-2 py-1.5 rounded-lg text-left transition-colors ${
                              selected
                                ? 'bg-amber-500/20 border border-amber-400/60 text-white'
                                : 'hover:bg-slate-800/90 border border-transparent text-slate-200'
                            }`}
                          >
                            <div className="flex items-center gap-2 min-w-0">
                              <span
                                className="h-5 w-7 rounded border border-slate-400/60 flex items-center justify-center gap-0.5 px-0.5 shrink-0"
                                style={{ backgroundColor: item.swatches[0] }}
                              >
                                <span className="h-1.5 w-1.5 rounded-full" style={{ backgroundColor: item.swatches[1] }} />
                                <span className="h-1.5 w-1.5 rounded-full" style={{ backgroundColor: item.swatches[2] }} />
                                <span className="h-1.5 w-1.5 rounded-full" style={{ backgroundColor: item.swatches[3] }} />
                              </span>
                              <div className="min-w-0">
                                <div className="text-[11px] font-medium truncate">{item.name}</div>
                                <div className="text-[10px] text-slate-400 truncate">{item.tag}</div>
                              </div>
                            </div>
                            {selected && <Check className="h-3.5 w-3.5 text-amber-400 shrink-0" />}
                          </button>
                        )
                      })}
                    </div>
                  </div>
                </div>
              </div>
            )}
          </div>

          {/* 字体与字号调节控件组 */}
          <div className="inline-flex items-center rounded-md bg-slate-950/90 border border-slate-700/80 overflow-hidden">
            <div className="hidden md:flex items-center pl-2 pr-1 text-slate-400 border-r border-slate-800">
              <Type className="h-3 w-3 mr-1 text-sky-400" />
              <select
                value={fontKey}
                onChange={(e) => changeFontPreset(e.target.value as FontPresetKey)}
                title="切换终端字体"
                className="bg-transparent text-[11px] text-slate-200 py-1 pr-1 focus:outline-none cursor-pointer"
              >
                <option value="jetbrains" className="bg-slate-900 text-slate-100">
                  JetBrains Mono
                </option>
                <option value="firacode" className="bg-slate-900 text-slate-100">
                  Fira Code
                </option>
                <option value="system" className="bg-slate-900 text-slate-100">
                  系统等宽
                </option>
              </select>
            </div>
            <button
              type="button"
              title="缩小字体 (Ctrl + - 或 Ctrl + 滚轮向下)"
              disabled={fontSize <= MIN_FONT_SIZE}
              onClick={() => applyFontSizeDelta(-1)}
              className="px-2 py-1 font-mono font-semibold text-slate-300 hover:text-white hover:bg-slate-800 disabled:opacity-35"
            >
              A-
            </button>
            <button
              type="button"
              title={`点击恢复默认字号 ${DEFAULT_FONT_SIZE}px (Ctrl + 0)`}
              onClick={resetFontSize}
              className="px-2 py-1 font-mono text-[11px] text-sky-300 hover:text-white hover:bg-slate-800 border-x border-slate-800 min-w-[44px] text-center"
            >
              {fontSize}px
            </button>
            <button
              type="button"
              title="放大字体 (Ctrl + + 或 Ctrl + 滚轮向上)"
              disabled={fontSize >= MAX_FONT_SIZE}
              onClick={() => applyFontSizeDelta(1)}
              className="px-2 py-1 font-mono font-semibold text-slate-300 hover:text-white hover:bg-slate-800 disabled:opacity-35"
            >
              A+
            </button>
          </div>

          <button
            type="button"
            title={fullscreen ? '退出全屏 (Esc)' : '全屏终端'}
            onClick={onToggleFullscreen}
            className="inline-flex items-center gap-1 px-2 py-1 rounded text-slate-300 hover:text-white hover:bg-slate-800 border border-slate-700/80"
          >
            {fullscreen ? <Minimize2 className="h-3.5 w-3.5" /> : <Maximize2 className="h-3.5 w-3.5" />}
            <span className="hidden sm:inline">{fullscreen ? '退出全屏' : '全屏'}</span>
          </button>

          {!tab.readonly && connState !== 'connected' && connState !== 'connecting' && onReconnect && (
            <button
              type="button"
              onClick={() => onReconnect(tab)}
              className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-indigo-600 hover:bg-indigo-500 text-white font-medium"
            >
              <RefreshCw className="h-3 w-3" />
              重连
            </button>
          )}
          {connState === 'connected' || connState === 'connecting' ? (
            <button
              type="button"
              onClick={handleDisconnect}
              className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-rose-600/90 hover:bg-rose-600 text-white font-medium"
            >
              <Power className="h-3 w-3" />
              断开
            </button>
          ) : (
            <button
              type="button"
              onClick={() => onCloseTab(tab.id)}
              className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-slate-700 hover:bg-slate-600 text-slate-200 font-medium"
            >
              关闭
            </button>
          )}
        </div>
      </div>

      {/* 高危命令审计提示条 */}
      {auditNotice && (
        <div
          className={`px-3.5 py-2 text-xs flex items-center justify-between gap-2 border-b shrink-0 ${
            auditNotice.action === 'BLOCK'
              ? 'bg-rose-950/90 border-rose-800 text-rose-100'
              : 'bg-amber-950/90 border-amber-800 text-amber-100'
          }`}
        >
          <div className="flex items-center gap-2 min-w-0">
            <AlertTriangle className="h-4 w-4 shrink-0" />
            <span className="font-semibold shrink-0">
              [{auditNotice.action === 'BLOCK' ? '已拦截高危命令' : '高危操作审计告警'} · {auditNotice.ruleId || auditNotice.riskLevel}]
            </span>
            <span className="truncate font-mono opacity-90">{auditNotice.command}</span>
            {auditNotice.message && <span className="hidden md:inline opacity-80 truncate">— {auditNotice.message}</span>}
          </div>
          <button
            type="button"
            onClick={() => setAuditNotice(null)}
            className="text-xs underline opacity-80 hover:opacity-100 shrink-0"
          >
            忽略
          </button>
        </div>
      )}

      {/* 状态提示（连接中或异常） */}
      {connState !== 'connected' && statusMsg && (
        <div className="px-3.5 py-1.5 text-[11px] bg-slate-950/80 border-b border-slate-800 text-slate-400 shrink-0">
          {statusMsg}
        </div>
      )}

      {/* Xterm 终端画布 + 侧滑 SFTP 文件管理器 + 防截屏动态水印 */}
      <div className="flex-1 min-h-0 w-full flex overflow-hidden">
        <div
          ref={termWrapRef}
          className="relative flex-1 min-w-0 min-h-0 px-3 py-2 overflow-hidden transition-colors duration-150"
          style={{ backgroundColor: activeTheme.theme.background }}
        >
          <div ref={hostElRef} className="w-full h-full" />
          <TerminalWatermark
            enabled={watermarkEnabled}
            prefixText={watermarkText}
            webUsername={webUsername || 'user'}
            clientIP={clientIP}
            targetLabel={`${tab.remoteUser}@${tab.host}`}
            isLightTheme={activeTheme.category === 'light'}
          />
          {fontHud && (
            <div className="pointer-events-none absolute bottom-4 right-5 z-20 px-3 py-1.5 rounded-lg bg-slate-900/95 border border-sky-500/40 text-xs font-mono text-sky-200 shadow-lg">
              {fontHud}
            </div>
          )}
        </div>
        {sftpOpen && tab.sessionUid && !tab.readonly && (
          <SFTPDrawer
            sessionUid={tab.sessionUid}
            hostLabel={`${tab.remoteUser}@${tab.host}:${tab.port}`}
            onClose={() => setSftpOpen(false)}
          />
        )}
      </div>
    </div>
  )
}
