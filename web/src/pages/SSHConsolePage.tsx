import React, { useCallback, useEffect, useRef, useState } from 'react'
import {
  Activity,
  Bell,
  Check,
  CheckCircle2,
  Copy,
  Download,
  Edit3,
  Eye,
  Film,
  FolderOpen,
  Import,
  KeyRound,
  ListChecks,
  Lock,
  Maximize2,
  Minimize2,
  PanelLeftClose,
  PanelLeftOpen,
  Play,
  Plus,
  Power,
  Radio,
  RefreshCw,
  Search,
  Server,
  Shield,
  ShieldAlert,
  Terminal,
  Trash2,
  Wifi,
  X,
  Zap,
} from 'lucide-react'
import { api } from '../api'
import { useAuth } from '../context/AuthContext'
import { useLayout } from '../components/Layout'
import { NotifySettingsModal } from '../components/NotifySettingsModal'
import { SSHAsciinemaModal } from '../components/SSHAsciinemaModal'
import {
  WebSSHTerminal,
  type TerminalConnState,
  type TerminalTabItem,
} from '../components/WebSSHTerminal'
import type {
  ActiveSSHSession,
  SSHAsset,
  SSHAuthType,
  SSHCommandLog,
  SSHFileLog,
  SSHSession,
  SSHSettingsResponse,
  SSHStats,
  SSHTestResult,
} from '../types'
import { formatBytes, formatDateTime, formatDuration, formatRelSec } from '../utils/format'

type SubTab = 'assets' | 'terminal' | 'online' | 'audit'
type AuditSubView = 'sessions' | 'commands' | 'files'

interface AssetFormState {
  id?: number
  name: string
  host: string
  port: number
  group_name: string
  agent_id: string
  use_agent_tunnel: boolean
  username: string
  auth_type: SSHAuthType
  secret: string
  passphrase: string
  allow_viewer: boolean
  block_dangerous: boolean
  description: string
  tags: string
}

const emptyAssetForm: AssetFormState = {
  name: '',
  host: '',
  port: 22,
  group_name: 'default',
  agent_id: '',
  use_agent_tunnel: false,
  username: 'root',
  auth_type: 'password',
  secret: '',
  passphrase: '',
  allow_viewer: false,
  block_dangerous: true,
  description: '',
  tags: '',
}

function authLabel(t: SSHAuthType) {
  switch (t) {
    case 'password':
      return '托管密码'
    case 'private_key':
      return '托管私钥'
    default:
      return '登录时输入'
  }
}

function sessionStatusBadge(st: string) {
  switch (st) {
    case 'active':
      return 'bg-emerald-50 text-emerald-700 border-emerald-200'
    case 'kicked':
      return 'bg-rose-50 text-rose-700 border-rose-200'
    case 'failed':
      return 'bg-amber-50 text-amber-700 border-amber-200'
    default:
      return 'bg-slate-100 text-slate-600 border-slate-200'
  }
}

function sessionStatusText(st: string) {
  switch (st) {
    case 'active':
      return '在线中'
    case 'kicked':
      return '已被踢断'
    case 'failed':
      return '连接失败'
    default:
      return '已归档'
  }
}

function riskBadgeClass(level: string) {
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

function fileActionBadge(action: string) {
  switch (action) {
    case 'UPLOAD':
      return 'bg-indigo-50 text-indigo-700 border-indigo-200'
    case 'DOWNLOAD':
      return 'bg-sky-50 text-sky-700 border-sky-200'
    case 'DELETE':
      return 'bg-rose-50 text-rose-700 border-rose-200'
    case 'RENAME':
      return 'bg-amber-50 text-amber-700 border-amber-200'
    case 'MKDIR':
      return 'bg-emerald-50 text-emerald-700 border-emerald-200'
    default:
      return 'bg-slate-100 text-slate-600 border-slate-200'
  }
}

function fileStatusBadge(status: string) {
  switch (status) {
    case 'success':
      return 'bg-emerald-50 text-emerald-700 border-emerald-200'
    case 'blocked':
      return 'bg-rose-600 text-white border-rose-600'
    default:
      return 'bg-amber-50 text-amber-700 border-amber-200'
  }
}

export function SSHConsolePage() {
  const { isAdmin, user } = useAuth()
  const { sidebarCollapsed, toggleSidebar, setFullBleed } = useLayout()
  const workbenchRef = useRef<HTMLDivElement | null>(null)

  const [subTab, setSubTab] = useState<SubTab>('assets')
  const [auditView, setAuditView] = useState<AuditSubView>('sessions')
  const [stats, setStats] = useState<SSHStats | null>(null)
  const [toast, setToast] = useState<{ type: 'ok' | 'err'; msg: string } | null>(null)
  const [sshSettingsRes, setSSHSettingsRes] = useState<SSHSettingsResponse | null>(null)
  const [settingsModalOpen, setSettingsModalOpen] = useState(false)
  const [gatewayCopied, setGatewayCopied] = useState(false)

  // 1. 资产清单状态
  const [assets, setAssets] = useState<SSHAsset[]>([])
  const [groups, setGroups] = useState<string[]>([])
  const [assetQ, setAssetQ] = useState('')
  const [assetGroup, setAssetGroup] = useState('')
  const [loadingAssets, setLoadingAssets] = useState(false)
  const [testingId, setTestingId] = useState<number | null>(null)
  const [testResults, setTestResults] = useState<Record<number, SSHTestResult>>({})

  // 新增/编辑资产弹窗
  const [assetModalOpen, setAssetModalOpen] = useState(false)
  const [assetForm, setAssetForm] = useState<AssetFormState>(emptyAssetForm)
  const [savingAsset, setSavingAsset] = useState(false)

  // 手动输密 / 快速直连弹窗
  const [connectModal, setConnectModal] = useState<{
    mode: 'asset_manual' | 'quick'
    asset?: SSHAsset
  } | null>(null)
  const [connHost, setConnHost] = useState('')
  const [connPort, setConnPort] = useState(22)
  const [connUser, setConnUser] = useState('root')
  const [connAuthType, setConnAuthType] = useState<'password' | 'private_key'>('password')
  const [connSecret, setConnSecret] = useState('')
  const [connPassphrase, setConnPassphrase] = useState('')
  const [connBlockDanger, setConnBlockDanger] = useState(true)
  const [connecting, setConnecting] = useState(false)

  // 2. 多标签 WebSSH 终端状态（跨子标签保持存活）
  const [tabs, setTabs] = useState<TerminalTabItem[]>([])
  const [activeTabId, setActiveTabId] = useState<string>('')
  const [fullscreen, setFullscreen] = useState(false)

  // 进入「SSH 网页终端」时自动撑满右侧全画幅，离开或卸载时恢复常规布局
  useEffect(() => {
    setFullBleed(subTab === 'terminal')
    return () => setFullBleed(false)
  }, [subTab, setFullBleed])

  // 监听原生浏览器全屏状态同步
  useEffect(() => {
    const onFsChange = () => {
      if (!document.fullscreenElement) {
        setFullscreen(false)
      }
    }
    document.addEventListener('fullscreenchange', onFsChange)
    return () => document.removeEventListener('fullscreenchange', onFsChange)
  }, [])

  const toggleFullscreen = useCallback(async () => {
    const el = workbenchRef.current
    if (!fullscreen) {
      setFullscreen(true)
      if (el && el.requestFullscreen) {
        try {
          await el.requestFullscreen()
        } catch {
          // 若浏览器拒绝原生全屏，保留 CSS fixed inset-0 沉浸全屏兜底
        }
      }
    } else {
      setFullscreen(false)
      if (document.fullscreenElement && document.exitFullscreen) {
        try {
          await document.exitFullscreen()
        } catch {
          // ignore
        }
      }
    }
  }, [fullscreen])

  const exitFullscreenAndSwitch = useCallback((target: SubTab) => {
    setFullscreen(false)
    if (document.fullscreenElement && document.exitFullscreen) {
      document.exitFullscreen().catch(() => {})
    }
    setSubTab(target)
  }, [])

  // 3. 在线会话监控状态
  const [activeSessions, setActiveSessions] = useState<ActiveSSHSession[]>([])
  const [loadingActive, setLoadingActive] = useState(false)

  // 4. SSH 审计会话与命令流水状态
  const [sessions, setSessions] = useState<SSHSession[]>([])
  const [sessTotal, setSessTotal] = useState(0)
  const [sessPage, setSessPage] = useState(1)
  const [sessQ, setSessQ] = useState('')
  const [sessStatus, setSessStatus] = useState('')
  const [sessOnlyDanger, setSessOnlyDanger] = useState(false)
  const [loadingSessions, setLoadingSessions] = useState(false)

  const [commands, setCommands] = useState<SSHCommandLog[]>([])
  const [cmdTotal, setCmdTotal] = useState(0)
  const [cmdPage, setCmdPage] = useState(1)
  const [cmdQ, setCmdQ] = useState('')
  const [cmdUser, setCmdUser] = useState('')
  const [cmdRisk, setCmdRisk] = useState('')
  const [cmdAction, setCmdAction] = useState('')
  const [loadingCommands, setLoadingCommands] = useState(false)

  const [fileLogs, setFileLogs] = useState<SSHFileLog[]>([])
  const [fileTotal, setFileTotal] = useState(0)
  const [filePage, setFilePage] = useState(1)
  const [fileQ, setFileQ] = useState('')
  const [fileAction, setFileAction] = useState('')
  const [fileStatus, setFileStatus] = useState('')
  const [loadingFiles, setLoadingFiles] = useState(false)

  // 录像回放弹窗
  const [playback, setPlayback] = useState<{ sessionId: number; seek?: number } | null>(null)

  const showToast = useCallback((type: 'ok' | 'err', msg: string) => {
    setToast({ type, msg })
    window.setTimeout(() => {
      setToast((cur) => (cur?.msg === msg ? null : cur))
    }, 4000)
  }, [])

  const loadSSHSettings = useCallback(async () => {
    try {
      const res = await api.getSSHSettings()
      setSSHSettingsRes(res)
    } catch {
      // ignore
    }
  }, [])

  const loadStats = useCallback(async () => {
    try {
      const res = await api.sshStats()
      setStats(res.stats)
    } catch {
      // ignore
    }
  }, [])

  const loadAssets = useCallback(async () => {
    setLoadingAssets(true)
    try {
      const res = await api.listSSHAssets({ q: assetQ || undefined, group: assetGroup || undefined })
      setAssets(res.items || [])
      setGroups(res.groups || [])
    } catch (err) {
      showToast('err', err instanceof Error ? err.message : '加载 SSH 资产清单失败')
    } finally {
      setLoadingAssets(false)
    }
  }, [assetQ, assetGroup, showToast])

  const loadActiveSessions = useCallback(async () => {
    setLoadingActive(true)
    try {
      const res = await api.listActiveSSHSessions()
      setActiveSessions(res.items || [])
    } catch {
      // ignore
    } finally {
      setLoadingActive(false)
    }
  }, [])

  const loadSessions = useCallback(async () => {
    setLoadingSessions(true)
    try {
      const res = await api.listSSHSessions({
        q: sessQ || undefined,
        status: sessStatus || undefined,
        has_danger: sessOnlyDanger ? 1 : undefined,
        page: sessPage,
        page_size: 20,
      })
      setSessions(res.items || [])
      setSessTotal(res.total || 0)
    } catch (err) {
      showToast('err', err instanceof Error ? err.message : '加载 SSH 审计会话失败')
    } finally {
      setLoadingSessions(false)
    }
  }, [sessQ, sessStatus, sessOnlyDanger, sessPage, showToast])

  const loadCommands = useCallback(async () => {
    setLoadingCommands(true)
    try {
      const res = await api.listSSHCommands({
        q: cmdQ || undefined,
        web_username: cmdUser || undefined,
        risk_level: cmdRisk || undefined,
        action: cmdAction || undefined,
        page: cmdPage,
        page_size: 30,
      })
      setCommands(res.items || [])
      setCmdTotal(res.total || 0)
    } catch (err) {
      showToast('err', err instanceof Error ? err.message : '加载 SSH 命令审计失败')
    } finally {
      setLoadingCommands(false)
    }
  }, [cmdQ, cmdUser, cmdRisk, cmdAction, cmdPage, showToast])

  const loadFileLogs = useCallback(async () => {
    setLoadingFiles(true)
    try {
      const res = await api.listSSHFiles({
        q: fileQ || undefined,
        action: fileAction || undefined,
        status: fileStatus || undefined,
        page: filePage,
        page_size: 30,
      })
      setFileLogs(res.items || [])
      setFileTotal(res.total || 0)
    } catch (err) {
      showToast('err', err instanceof Error ? err.message : '加载 SFTP 文件审计日志失败')
    } finally {
      setLoadingFiles(false)
    }
  }, [fileQ, fileAction, fileStatus, filePage, showToast])

  useEffect(() => {
    loadStats()
    loadAssets()
    loadSSHSettings()
  }, [loadStats, loadAssets, loadSSHSettings])

  useEffect(() => {
    if (subTab === 'online') {
      loadActiveSessions()
      const timer = window.setInterval(() => {
        loadActiveSessions()
        loadStats()
      }, 5000)
      return () => window.clearInterval(timer)
    }
    if (subTab === 'audit') {
      loadStats()
      if (auditView === 'sessions') {
        loadSessions()
      } else if (auditView === 'commands') {
        loadCommands()
      } else {
        loadFileLogs()
      }
    }
  }, [subTab, auditView, loadActiveSessions, loadSessions, loadCommands, loadFileLogs, loadStats])

  // 打开新的 WebSSH 终端标签页并自动跳转至「网页终端」
  const openTerminalTab = useCallback(
    (item: Omit<TerminalTabItem, 'id' | 'state'>) => {
      const id = `tab-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`
      const next: TerminalTabItem = {
        ...item,
        id,
        state: 'connecting',
      }
      setTabs((prev) => [...prev, next])
      setActiveTabId(id)
      setSubTab('terminal')
      window.setTimeout(() => {
        loadStats()
        loadActiveSessions()
      }, 1200)
    },
    [loadStats, loadActiveSessions]
  )

  // 点击资产清单中的「SSH 登录」按钮
  const handleLoginAsset = async (asset: SSHAsset, forcePrompt = false) => {
    if (forcePrompt || asset.auth_type === 'manual' || !asset.has_secret) {
      setConnHost(asset.host)
      setConnPort(asset.port || 22)
      setConnUser(asset.username || 'root')
      setConnAuthType(asset.auth_type === 'private_key' ? 'private_key' : 'password')
      setConnSecret('')
      setConnPassphrase('')
      setConnBlockDanger(asset.block_dangerous)
      setConnectModal({ mode: 'asset_manual', asset })
      return
    }

    setConnecting(true)
    try {
      const res = await api.createSSHTicket({
        mode: 'ssh',
        asset_id: asset.id,
        cols: 120,
        rows: 36,
      })
      openTerminalTab({
        ticket: res.ticket,
        assetId: asset.id,
        assetName: res.asset_name || asset.name,
        host: res.host || asset.host,
        port: res.port || asset.port,
        remoteUser: res.username || asset.username,
      })
    } catch (err) {
      showToast('err', err instanceof Error ? err.message : '签发 SSH 连接票据失败')
    } finally {
      setConnecting(false)
    }
  }

  // 打开「快速直连」弹窗（管理员）
  const openQuickConnect = () => {
    setConnHost('')
    setConnPort(22)
    setConnUser('root')
    setConnAuthType('password')
    setConnSecret('')
    setConnPassphrase('')
    setConnBlockDanger(true)
    setConnectModal({ mode: 'quick' })
  }

  // 提交手动凭证 / 快速直连表单
  const handleSubmitConnectModal = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!connectModal) return
    setConnecting(true)
    try {
      const payload =
        connectModal.mode === 'asset_manual' && connectModal.asset
          ? {
              mode: 'ssh' as const,
              asset_id: connectModal.asset.id,
              username: connUser.trim() || connectModal.asset.username,
              auth_type: connAuthType,
              secret: connSecret,
              passphrase: connPassphrase,
              cols: 120,
              rows: 36,
            }
          : {
              mode: 'ssh' as const,
              host: connHost.trim(),
              port: connPort || 22,
              asset_name: `直连 ${connHost.trim()}`,
              username: connUser.trim() || 'root',
              auth_type: connAuthType,
              secret: connSecret,
              passphrase: connPassphrase,
              block_dangerous: connBlockDanger,
              cols: 120,
              rows: 36,
            }

      const res = await api.createSSHTicket(payload)
      const assetRef = connectModal.asset
      setConnectModal(null)
      setConnSecret('')
      setConnPassphrase('')
      openTerminalTab({
        ticket: res.ticket,
        assetId: assetRef?.id,
        assetName: res.asset_name || assetRef?.name || connHost.trim(),
        host: res.host || assetRef?.host || connHost.trim(),
        port: res.port || assetRef?.port || connPort || 22,
        remoteUser: res.username || connUser.trim() || 'root',
      })
    } catch (err) {
      showToast('err', err instanceof Error ? err.message : '发起 SSH 连接失败')
    } finally {
      setConnecting(false)
    }
  }

  // 终端断开后点击「重连」
  const handleReconnectTab = async (tab: TerminalTabItem) => {
    if (tab.assetId) {
      const asset = assets.find((a) => a.id === tab.assetId)
      if (asset) {
        if (asset.auth_type === 'manual' || !asset.has_secret) {
          handleLoginAsset(asset, true)
          return
        }
        try {
          const res = await api.createSSHTicket({
            mode: 'ssh',
            asset_id: asset.id,
            cols: 120,
            rows: 36,
          })
          setTabs((prev) =>
            prev.map((t) =>
              t.id === tab.id ? { ...t, ticket: res.ticket, state: 'connecting' } : t
            )
          )
        } catch (err) {
          showToast('err', err instanceof Error ? err.message : '重连失败')
        }
        return
      }
    }
    setConnHost(tab.host)
    setConnPort(tab.port)
    setConnUser(tab.remoteUser)
    setConnAuthType('password')
    setConnSecret('')
    setConnPassphrase('')
    setConnectModal({ mode: 'quick' })
  }

  const handleCloseTab = (tabId: string) => {
    setTabs((prev) => {
      const idx = prev.findIndex((t) => t.id === tabId)
      const next = prev.filter((t) => t.id !== tabId)
      if (activeTabId === tabId) {
        if (next.length > 0) {
          const nextIdx = Math.min(idx, next.length - 1)
          setActiveTabId(next[nextIdx].id)
        } else {
          setActiveTabId('')
          setFullscreen(false)
        }
      }
      return next
    })
    window.setTimeout(() => {
      loadStats()
      loadActiveSessions()
    }, 600)
  }

  const handleTabStateChange = useCallback(
    (tabId: string, st: TerminalConnState, meta?: { sessionUid?: string; sessionId?: number }) => {
      setTabs((prev) =>
        prev.map((t) =>
          t.id === tabId
            ? {
                ...t,
                state: st,
                sessionUid: meta?.sessionUid ?? t.sessionUid,
                sessionId: meta?.sessionId ?? t.sessionId,
              }
            : t
        )
      )
      if (st === 'closed' || st === 'kicked') {
        window.setTimeout(() => {
          loadStats()
          loadActiveSessions()
        }, 600)
      }
    },
    [loadStats, loadActiveSessions]
  )

  // 管理员：实时旁观在线会话
  const handleWatchSession = async (s: ActiveSSHSession) => {
    try {
      const res = await api.createSSHTicket({
        mode: 'watch',
        watch_session_uid: s.session_uid,
      })
      openTerminalTab({
        ticket: res.ticket,
        assetName: `[旁观] ${s.web_username} -> ${s.asset_name}`,
        host: s.host,
        port: s.port,
        remoteUser: s.remote_user,
        readonly: true,
        watchSessionUid: s.session_uid,
      })
    } catch (err) {
      showToast('err', err instanceof Error ? err.message : '开启实时旁观失败')
    }
  }

  // 管理员：强制断开在线会话
  const handleKickSession = async (s: ActiveSSHSession) => {
    const reason = window.prompt(
      `确认强制终止 ${s.web_username} 登录到 ${s.remote_user}@${s.host} 的会话？\n可选填终止原因：`,
      '管理员安全介入'
    )
    if (reason === null) return
    try {
      await api.terminateSSHSession(s.session_uid, reason)
      showToast('ok', `已强制断开会话 ${s.session_uid}`)
      loadActiveSessions()
      loadStats()
    } catch (err) {
      showToast('err', err instanceof Error ? err.message : '强制断开失败')
    }
  }

  // 管理员：新增 / 编辑 SSH 资产
  const openCreateAsset = () => {
    setAssetForm(emptyAssetForm)
    setAssetModalOpen(true)
  }

  const openEditAsset = (a: SSHAsset) => {
    setAssetForm({
      id: a.id,
      name: a.name,
      host: a.host,
      port: a.port || 22,
      group_name: a.group_name || 'default',
      agent_id: a.agent_id || '',
      use_agent_tunnel: !!a.use_agent_tunnel,
      username: a.username || 'root',
      auth_type: a.auth_type || 'manual',
      secret: '',
      passphrase: '',
      allow_viewer: a.allow_viewer,
      block_dangerous: a.block_dangerous,
      description: a.description || '',
      tags: a.tags || '',
    })
    setAssetModalOpen(true)
  }

  const handleSaveAsset = async (e: React.FormEvent) => {
    e.preventDefault()
    setSavingAsset(true)
    try {
      const payload = {
        name: assetForm.name.trim() || assetForm.host.trim(),
        host: assetForm.host.trim(),
        port: Number(assetForm.port) || 22,
        group_name: assetForm.group_name.trim() || 'default',
        agent_id: assetForm.agent_id.trim(),
        use_agent_tunnel: assetForm.use_agent_tunnel,
        username: assetForm.username.trim() || 'root',
        auth_type: assetForm.auth_type,
        secret: assetForm.secret || undefined,
        passphrase: assetForm.passphrase || undefined,
        allow_viewer: assetForm.allow_viewer,
        block_dangerous: assetForm.block_dangerous,
        description: assetForm.description.trim(),
        tags: assetForm.tags.trim(),
      }
      if (assetForm.id) {
        await api.updateSSHAsset(assetForm.id, payload)
        showToast('ok', `已更新 SSH 资产 ${payload.name}`)
      } else {
        await api.createSSHAsset(payload)
        showToast('ok', `已新增 SSH 资产 ${payload.name}`)
      }
      setAssetModalOpen(false)
      loadAssets()
      loadStats()
    } catch (err) {
      showToast('err', err instanceof Error ? err.message : '保存 SSH 资产失败')
    } finally {
      setSavingAsset(false)
    }
  }

  const handleDeleteAsset = async (a: SSHAsset) => {
    if (!window.confirm(`确认删除 SSH 服务器资产「${a.name} (${a.host}:${a.port})」？`)) return
    try {
      await api.deleteSSHAsset(a.id)
      showToast('ok', `已删除资产 ${a.name}`)
      loadAssets()
      loadStats()
    } catch (err) {
      showToast('err', err instanceof Error ? err.message : '删除失败')
    }
  }

  const handleImportAgents = async () => {
    try {
      const res = await api.importAgentsToSSH()
      showToast('ok', `从已接入 Agent 导入完成：新增 ${res.added} 台，跳过已有 ${res.skipped} 台`)
      loadAssets()
      loadStats()
    } catch (err) {
      showToast('err', err instanceof Error ? err.message : '导入失败')
    }
  }

  const handleTestAsset = async (a: SSHAsset) => {
    if (a.auth_type === 'manual' || !a.has_secret) {
      showToast('err', '该资产为「登录时输入」模式，未托管密码/私钥，无法后台免密探测')
      return
    }
    setTestingId(a.id)
    try {
      const res = await api.testSSHAsset(a.id)
      setTestResults((prev) => ({ ...prev, [a.id]: res }))
      if (res.ok) {
        showToast('ok', `${a.name} 连通正常 (${res.latency_ms}ms)`)
        loadAssets()
      } else {
        showToast('err', `${a.name} 测试失败: ${res.error || '未知错误'}`)
      }
    } catch (err) {
      showToast('err', err instanceof Error ? err.message : '测试连通失败')
    } finally {
      setTestingId(null)
    }
  }

  const handleDeleteSession = async (s: SSHSession) => {
    if (!window.confirm(`确认删除 SSH 审计会话 #${s.id} 及其录像文件？`)) return
    try {
      await api.deleteSSHSession(s.id)
      showToast('ok', `已删除 SSH 审计会话 #${s.id}`)
      loadSessions()
      loadStats()
    } catch (err) {
      showToast('err', err instanceof Error ? err.message : '删除失败')
    }
  }

  const liveTabCount = tabs.filter((t) => t.state === 'connected' || t.state === 'connecting').length
  const isTerminalMode = subTab === 'terminal'

  return (
    <div className={isTerminalMode ? 'flex-1 w-full h-full min-h-0 flex flex-col overflow-hidden' : 'space-y-5'}>
      {/* 非终端模式下展示标题、指标卡与模块切换栏；进入终端模式后由终端撑满整个右侧区域 */}
      {!isTerminalMode && (
        <>
          {/* 顶部标题与概览统计 */}
          <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
            <div>
              <div className="flex flex-wrap items-center gap-2.5">
                <h1 className="text-xl font-bold text-slate-900 flex items-center gap-2">
                  <Terminal className="h-5 w-5 text-indigo-600" />
                  SSH 网页终端与审计堡垒机
                </h1>
                <span className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-xs font-medium bg-rose-50 text-rose-700 border border-rose-200">
                  <span className="h-1.5 w-1.5 rounded-full bg-rose-500 animate-pulse" />
                  网页终端全程录像已全部开启
                </span>
              </div>
              <p className="text-xs text-slate-500 mt-1">
                从后台受控资产清单选择服务器直接登录网页 SSH 终端，自动开启全过程录像、逐条命令审计、高危拦截与在线实时监控
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              {isAdmin && (
                <>
                  <button
                    onClick={() => setSettingsModalOpen(true)}
                    className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs font-medium bg-white hover:bg-slate-50 text-slate-700 border border-slate-200 shadow-sm"
                  >
                    <Bell className="h-3.5 w-3.5 text-rose-500" />
                    水印与告警通知
                  </button>
                  <button
                    onClick={openQuickConnect}
                    className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs font-medium bg-white hover:bg-slate-50 text-slate-700 border border-slate-200 shadow-sm"
                  >
                    <Zap className="h-3.5 w-3.5 text-amber-500" />
                    快速直连
                  </button>
                  <button
                    onClick={handleImportAgents}
                    className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs font-medium bg-white hover:bg-slate-50 text-slate-700 border border-slate-200 shadow-sm"
                  >
                    <Import className="h-3.5 w-3.5 text-indigo-600" />
                    从 Agent 导入
                  </button>
                  <button
                    onClick={openCreateAsset}
                    className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-semibold bg-indigo-600 hover:bg-indigo-700 text-white shadow-sm"
                  >
                    <Plus className="h-3.5 w-3.5" />
                    新增服务器资产
                  </button>
                </>
              )}
            </div>
          </div>

          {/* Toast 提示 */}
          {toast && (
            <div
              className={`px-4 py-2.5 rounded-xl text-sm flex items-center justify-between border ${
                toast.type === 'ok'
                  ? 'bg-emerald-50 border-emerald-200 text-emerald-800'
                  : 'bg-rose-50 border-rose-200 text-rose-800'
              }`}
            >
              <span>{toast.msg}</span>
              <button onClick={() => setToast(null)} className="opacity-70 hover:opacity-100">
                <X className="h-4 w-4" />
              </button>
            </div>
          )}

          {/* 核心指标条 */}
          <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-3">
            <div className="bg-white rounded-xl border border-slate-200 px-4 py-3">
              <div className="text-xs text-slate-500">托管 SSH 资产</div>
              <div className="text-xl font-bold text-slate-900 mt-0.5">{stats?.total_assets ?? assets.length}</div>
            </div>
            <div className="bg-white rounded-xl border border-slate-200 px-4 py-3">
              <div className="text-xs text-slate-500">当前在线会话</div>
              <div className="text-xl font-bold text-emerald-600 mt-0.5">{stats?.active_sessions ?? 0}</div>
            </div>
            <div className="bg-white rounded-xl border border-slate-200 px-4 py-3">
              <div className="text-xs text-slate-500">历史 SSH 录像</div>
              <div className="text-xl font-bold text-slate-900 mt-0.5">{stats?.total_sessions ?? 0}</div>
            </div>
            <div className="bg-white rounded-xl border border-slate-200 px-4 py-3">
              <div className="text-xs text-slate-500">累计审计命令</div>
              <div className="text-xl font-bold text-indigo-600 mt-0.5">{stats?.total_commands ?? 0}</div>
            </div>
            <div className="bg-white rounded-xl border border-slate-200 px-4 py-3">
              <div className="text-xs text-slate-500">SFTP 文件审计</div>
              <div className="text-xl font-bold text-sky-600 mt-0.5">{stats?.file_ops_count ?? 0}</div>
            </div>
            <div className="bg-white rounded-xl border border-slate-200 px-4 py-3">
              <div className="text-xs text-slate-500">高危 / 已拦截</div>
              <div className="text-xl font-bold text-rose-600 mt-0.5">
                {stats?.danger_commands ?? 0}
                <span className="text-xs font-normal text-slate-400 ml-1.5">
                  (阻断 {stats?.blocked_commands ?? 0})
                </span>
              </div>
            </div>
          </div>

          {/* 子模块切换栏 */}
          <div className="bg-white rounded-xl border border-slate-200 p-1.5 flex flex-wrap items-center gap-1.5">
            <button
              onClick={() => setSubTab('assets')}
              className={`inline-flex items-center gap-2 px-4 py-2 rounded-lg text-sm font-medium transition-colors ${
                subTab === 'assets'
                  ? 'bg-indigo-600 text-white shadow-sm'
                  : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900'
              }`}
            >
              <Server className="h-4 w-4" />
              服务器资产清单
              <span
                className={`px-1.5 py-0.5 rounded-full text-[11px] font-semibold ${
                  subTab === 'assets' ? 'bg-white/20 text-white' : 'bg-slate-100 text-slate-600'
                }`}
              >
                {assets.length}
              </span>
            </button>

            <button
              onClick={() => setSubTab('terminal')}
              className="inline-flex items-center gap-2 px-4 py-2 rounded-lg text-sm font-medium transition-colors text-slate-600 hover:bg-slate-100 hover:text-slate-900"
            >
              <Terminal className="h-4 w-4" />
              SSH 网页终端
              {tabs.length > 0 && (
                <span
                  className={`px-1.5 py-0.5 rounded-full text-[11px] font-semibold ${
                    liveTabCount > 0
                      ? 'bg-emerald-100 text-emerald-700'
                      : 'bg-slate-100 text-slate-600'
                  }`}
                >
                  {liveTabCount > 0 ? `${liveTabCount} 在线` : tabs.length}
                </span>
              )}
            </button>

            <button
              onClick={() => setSubTab('online')}
              className={`inline-flex items-center gap-2 px-4 py-2 rounded-lg text-sm font-medium transition-colors ${
                subTab === 'online'
                  ? 'bg-indigo-600 text-white shadow-sm'
                  : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900'
              }`}
            >
              <Activity className="h-4 w-4" />
              在线会话监控
              {(stats?.active_sessions ?? 0) > 0 && (
                <span
                  className={`px-1.5 py-0.5 rounded-full text-[11px] font-semibold ${
                    subTab === 'online' ? 'bg-white/20 text-white' : 'bg-emerald-100 text-emerald-700'
                  }`}
                >
                  {stats?.active_sessions}
                </span>
              )}
            </button>

            <button
              onClick={() => setSubTab('audit')}
              className={`inline-flex items-center gap-2 px-4 py-2 rounded-lg text-sm font-medium transition-colors ${
                subTab === 'audit'
                  ? 'bg-indigo-600 text-white shadow-sm'
                  : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900'
              }`}
            >
              <ListChecks className="h-4 w-4" />
              SSH 审计与录像回放
            </button>
          </div>
        </>
      )}

      {/* ==================== TAB 1: 服务器资产清单 ==================== */}
      {subTab === 'assets' && (
        <div className="space-y-4">
          {/* 原生 SSH 代理网关 (:2222) 与 Agent 反向隧道状态引导条 */}
          {sshSettingsRes?.gateway_enabled && (() => {
            const gwPort = sshSettingsRes.gateway_port || 2222
            const gwHost = window.location.hostname || '127.0.0.1'
            const gwCmd = `ssh ${user?.username || 'admin'}@${gwHost} -p ${gwPort}`
            const tunnelCount = sshSettingsRes.online_tunnels?.length ?? 0
            return (
              <div className="bg-gradient-to-r from-slate-900 via-slate-900 to-indigo-950 text-slate-100 rounded-xl border border-slate-800 px-4 py-3 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-2.5 shadow-sm">
                <div className="flex flex-wrap items-center gap-2.5 text-xs">
                  <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-indigo-500/20 text-indigo-200 border border-indigo-400/30 font-semibold">
                    <Terminal className="h-3.5 w-3.5 text-indigo-300" />
                    原生 SSH 网关已就绪 (:{gwPort})
                  </span>
                  <span className="text-slate-300">
                    支持 Xshell / iTerm2 / 终端直连（交互选单或 <code className="text-amber-300 font-mono">{user?.username || 'admin'}#资产ID</code> 直达，全程强制录像与高危阻断）
                  </span>
                  {tunnelCount > 0 && (
                    <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-emerald-500/15 text-emerald-300 border border-emerald-400/30 font-medium">
                      <Radio className="h-3 w-3 animate-pulse" />
                      {tunnelCount} 条 Agent 反向隧道在线
                    </span>
                  )}
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  <code className="px-2.5 py-1.5 rounded-lg bg-slate-950/80 border border-slate-700/80 text-xs font-mono text-emerald-300 select-all">
                    {gwCmd}
                  </code>
                  <button
                    type="button"
                    onClick={() => {
                      navigator.clipboard?.writeText(gwCmd).catch(() => {})
                      setGatewayCopied(true)
                      window.setTimeout(() => setGatewayCopied(false), 1800)
                    }}
                    className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-xs font-medium bg-indigo-600 hover:bg-indigo-500 text-white"
                  >
                    {gatewayCopied ? (
                      <>
                        <Check className="h-3.5 w-3.5" />
                        已复制
                      </>
                    ) : (
                      <>
                        <Copy className="h-3.5 w-3.5" />
                        复制命令
                      </>
                    )}
                  </button>
                </div>
              </div>
            )
          })()}

          <div className="bg-white rounded-xl border border-slate-200 p-3.5 flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-2.5 flex-1 min-w-[240px]">
              <div className="relative flex-1 max-w-sm">
                <Search className="h-4 w-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
                <input
                  value={assetQ}
                  onChange={(e) => setAssetQ(e.target.value)}
                  placeholder="搜索服务器名称、IP、账号、标签..."
                  className="w-full pl-9 pr-3 py-2 rounded-lg border border-slate-200 text-sm focus:outline-none focus:ring-2 focus:ring-indigo-500"
                />
              </div>
              <select
                value={assetGroup}
                onChange={(e) => setAssetGroup(e.target.value)}
                className="px-3 py-2 rounded-lg border border-slate-200 text-sm bg-white focus:outline-none focus:ring-2 focus:ring-indigo-500"
              >
                <option value="">全部分组</option>
                {groups.map((g) => (
                  <option key={g} value={g}>
                    分组: {g}
                  </option>
                ))}
              </select>
            </div>
            <button
              onClick={() => {
                loadAssets()
                loadSSHSettings()
              }}
              disabled={loadingAssets}
              className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs font-medium bg-slate-100 hover:bg-slate-200 text-slate-700"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loadingAssets ? 'animate-spin' : ''}`} />
              刷新清单
            </button>
          </div>

          {assets.length === 0 ? (
            <div className="bg-white rounded-xl border border-dashed border-slate-300 p-12 text-center">
              <Server className="h-10 w-10 text-slate-300 mx-auto mb-3" />
              <div className="text-sm font-medium text-slate-700">
                {isAdmin ? '暂无可登录的 SSH 服务器资产' : '当前账号暂未分配可登录的 SSH 服务器资产'}
              </div>
              <p className="text-xs text-slate-400 mt-1">
                {isAdmin
                  ? '点击右上角「新增服务器资产」或「从 Agent 导入」添加目标主机，配置完成后即可点击一键网页 SSH 登录。'
                  : '请联系管理员在资产清单中勾选「允许普通用户登录」授权。'}
              </p>
            </div>
          ) : (
            <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
              {assets.map((asset) => {
                const tr = testResults[asset.id]
                return (
                  <div
                    key={asset.id}
                    className="bg-white rounded-xl border border-slate-200 hover:border-indigo-300 hover:shadow-md transition-all p-4 flex flex-col justify-between gap-3"
                  >
                    <div>
                      <div className="flex items-start justify-between gap-2">
                        <div className="min-w-0">
                          <div className="flex items-center gap-2">
                            <span className="text-[11px] font-mono text-slate-400 shrink-0">#{asset.id}</span>
                            <span className="font-semibold text-slate-900 truncate">{asset.name}</span>
                            <span className="px-2 py-0.5 rounded-full text-[11px] bg-slate-100 text-slate-600 font-medium shrink-0">
                              {asset.group_name || 'default'}
                            </span>
                          </div>
                          <div className="text-xs font-mono text-indigo-700 mt-1 truncate">
                            ssh {asset.username}@{asset.host} -p {asset.port}
                          </div>
                        </div>
                        {asset.block_dangerous && (
                          <span
                            title="已开启高危命令拦截保护"
                            className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[11px] font-medium bg-emerald-50 text-emerald-700 border border-emerald-200 shrink-0"
                          >
                            <Shield className="h-3 w-3" />
                            阻断护航
                          </span>
                        )}
                      </div>

                      {asset.description && (
                        <p className="text-xs text-slate-500 mt-2 line-clamp-2">{asset.description}</p>
                      )}

                      <div className="flex flex-wrap items-center gap-1.5 mt-3 text-[11px]">
                        <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-slate-50 border border-slate-200 text-slate-600">
                          <KeyRound className="h-3 w-3 text-slate-400" />
                          {authLabel(asset.auth_type)}
                          {asset.auth_type !== 'manual' && !asset.has_secret && ' (未填)'}
                        </span>
                        <span
                          className={`inline-flex items-center gap-1 px-2 py-0.5 rounded border ${
                            asset.allow_viewer
                              ? 'bg-sky-50 border-sky-200 text-sky-700'
                              : 'bg-slate-50 border-slate-200 text-slate-500'
                          }`}
                        >
                          <Lock className="h-3 w-3" />
                          {asset.allow_viewer ? '已授权普通用户' : '仅管理员'}
                        </span>
                        {asset.agent_id && asset.use_agent_tunnel ? (
                          <span
                            title={`通过 Agent (${asset.agent_id}) 出站反向隧道免公网 SSH 端口接入`}
                            className={`inline-flex items-center gap-1 px-2 py-0.5 rounded border font-medium ${
                              asset.tunnel_online
                                ? 'bg-emerald-50 border-emerald-200 text-emerald-700'
                                : 'bg-amber-50 border-amber-200 text-amber-700'
                            }`}
                          >
                            <Radio className={`h-3 w-3 ${asset.tunnel_online ? 'animate-pulse' : ''}`} />
                            {asset.tunnel_online ? 'Agent 隧道在线' : 'Agent 隧道离线'}
                          </span>
                        ) : asset.agent_id ? (
                          <span className="px-2 py-0.5 rounded bg-indigo-50 border border-indigo-200 text-indigo-700 font-mono">
                            Agent 关联
                          </span>
                        ) : null}
                      </div>

                      {(asset.host_key_fingerprint || asset.last_connected_at || tr) && (
                        <div className="mt-2.5 pt-2.5 border-t border-slate-100 space-y-1 text-[11px] text-slate-400">
                          {asset.host_key_fingerprint && (
                            <div className="font-mono truncate" title={asset.host_key_fingerprint}>
                              指纹: {asset.host_key_fingerprint}
                            </div>
                          )}
                          {asset.last_connected_at && (
                            <div>最近登录: {formatDateTime(asset.last_connected_at)}</div>
                          )}
                          {tr && (
                            <div className={tr.ok ? 'text-emerald-600 font-medium' : 'text-rose-600'}>
                              {tr.ok ? `✓ 连通正常 (${tr.latency_ms}ms)` : `✗ ${tr.error}`}
                            </div>
                          )}
                        </div>
                      )}
                    </div>

                    <div className="pt-2 border-t border-slate-100 flex items-center justify-between gap-2">
                      <button
                        disabled={connecting}
                        onClick={() => handleLoginAsset(asset)}
                        className="flex-1 inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-lg text-xs font-semibold bg-indigo-600 hover:bg-indigo-700 text-white shadow-sm disabled:opacity-50"
                      >
                        <Terminal className="h-3.5 w-3.5" />
                        SSH 登录
                      </button>

                      {isAdmin && (
                        <div className="flex items-center gap-1">
                          <button
                            title="测试连通性"
                            disabled={testingId === asset.id}
                            onClick={() => handleTestAsset(asset)}
                            className="p-2 rounded-lg text-slate-500 hover:text-indigo-600 hover:bg-indigo-50 border border-slate-200"
                          >
                            <Wifi className={`h-3.5 w-3.5 ${testingId === asset.id ? 'animate-pulse text-indigo-600' : ''}`} />
                          </button>
                          <button
                            title="编辑资产"
                            onClick={() => openEditAsset(asset)}
                            className="p-2 rounded-lg text-slate-500 hover:text-slate-800 hover:bg-slate-100 border border-slate-200"
                          >
                            <Edit3 className="h-3.5 w-3.5" />
                          </button>
                          <button
                            title="删除资产"
                            onClick={() => handleDeleteAsset(asset)}
                            className="p-2 rounded-lg text-slate-500 hover:text-rose-600 hover:bg-rose-50 border border-slate-200"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        </div>
                      )}
                    </div>
                  </div>
                )
              })}
            </div>
          )}
        </div>
      )}

      {/* ==================== TAB 2: SSH 网页终端（撑满右侧区域 + 隐藏左侧菜单 + 原生全屏） ==================== */}
      <div
        ref={workbenchRef}
        className={`${
          isTerminalMode ? 'flex' : 'hidden'
        } flex-col overflow-hidden bg-slate-950 ${
          fullscreen
            ? 'fixed inset-0 z-50 w-screen h-screen'
            : 'flex-1 w-full h-full min-h-0'
        }`}
      >
        {/* 顶部紧凑工作台栏：左侧菜单折叠 + 快速切换 + 多会话标签 + 原生全屏 */}
        <div className="bg-slate-950 border-b border-slate-800 px-2 py-1.5 flex items-center justify-between gap-2 shrink-0">
          <div className="flex items-center gap-1 min-w-0 overflow-x-auto flex-1">
            {!fullscreen && (
              <button
                type="button"
                onClick={toggleSidebar}
                title={sidebarCollapsed ? '展开左侧主菜单' : '隐藏左侧主菜单（终端全宽）'}
                className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md text-xs font-medium bg-slate-900 hover:bg-slate-800 text-slate-200 border border-slate-700/80 shrink-0"
              >
                {sidebarCollapsed ? (
                  <>
                    <PanelLeftOpen className="h-3.5 w-3.5 text-indigo-400" />
                    <span className="hidden sm:inline">展开菜单</span>
                  </>
                ) : (
                  <>
                    <PanelLeftClose className="h-3.5 w-3.5 text-indigo-400" />
                    <span className="hidden sm:inline">隐藏菜单</span>
                  </>
                )}
              </button>
            )}

            {/* 快速切回资产清单 / 在线监控 / 审计录像（不中断当前终端） */}
            <div className="inline-flex items-center bg-slate-900 rounded-md p-0.5 border border-slate-800 shrink-0 mr-1">
              <button
                type="button"
                onClick={() => exitFullscreenAndSwitch('assets')}
                className="inline-flex items-center gap-1 px-2 py-1 rounded text-[11px] text-slate-300 hover:text-white hover:bg-slate-800"
                title="返回服务器资产清单（当前 SSH 会话保持后台在线）"
              >
                <Server className="h-3 w-3" />
                <span>资产清单</span>
              </button>
              <button
                type="button"
                onClick={() => exitFullscreenAndSwitch('online')}
                className="inline-flex items-center gap-1 px-2 py-1 rounded text-[11px] text-slate-300 hover:text-white hover:bg-slate-800"
              >
                <Activity className="h-3 w-3" />
                <span className="hidden md:inline">在线监控</span>
              </button>
              <button
                type="button"
                onClick={() => exitFullscreenAndSwitch('audit')}
                className="inline-flex items-center gap-1 px-2 py-1 rounded text-[11px] text-slate-300 hover:text-white hover:bg-slate-800"
              >
                <Film className="h-3 w-3" />
                <span className="hidden md:inline">录像审计</span>
              </button>
            </div>

            {/* 已打开的多台服务器终端标签 */}
            {tabs.map((tab) => {
              const isAct = tab.id === activeTabId
              return (
                <div
                  key={tab.id}
                  onClick={() => setActiveTabId(tab.id)}
                  className={`group flex items-center gap-2 px-3 py-1.5 rounded-md text-xs cursor-pointer border max-w-[230px] shrink-0 transition-colors ${
                    isAct
                      ? 'bg-indigo-600/25 text-white border-indigo-500/60 font-medium'
                      : 'bg-slate-900/70 text-slate-400 border-slate-800 hover:bg-slate-800 hover:text-slate-200'
                  }`}
                >
                  <span
                    className={`h-2 w-2 rounded-full shrink-0 ${
                      tab.state === 'connected'
                        ? 'bg-emerald-400'
                        : tab.state === 'connecting'
                        ? 'bg-sky-400 animate-pulse'
                        : tab.state === 'kicked' || tab.state === 'error'
                        ? 'bg-rose-500'
                        : 'bg-slate-500'
                    }`}
                  />
                  <span className="truncate">{tab.assetName}</span>
                  <button
                    type="button"
                    onClick={(e) => {
                      e.stopPropagation()
                      handleCloseTab(tab.id)
                    }}
                    className="p-0.5 rounded text-slate-400 hover:text-white hover:bg-slate-700"
                  >
                    <X className="h-3 w-3" />
                  </button>
                </div>
              )
            })}

            <button
              type="button"
              onClick={() => exitFullscreenAndSwitch('assets')}
              className="inline-flex items-center gap-1 px-2 py-1.5 rounded-md text-xs text-slate-300 hover:text-white hover:bg-slate-800 shrink-0"
              title="从资产清单选择新主机连接"
            >
              <Plus className="h-3.5 w-3.5" />
              <span className="hidden lg:inline">新建连接</span>
            </button>
          </div>

          <div className="flex items-center gap-1.5 shrink-0">
            <button
              type="button"
              onClick={toggleFullscreen}
              className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-md text-xs font-medium bg-slate-900 hover:bg-slate-800 text-slate-200 border border-slate-700/80"
              title={fullscreen ? '退出全屏 (Esc)' : '进入全屏'}
            >
              {fullscreen ? (
                <>
                  <Minimize2 className="h-3.5 w-3.5 text-amber-400" />
                  <span>退出全屏</span>
                </>
              ) : (
                <>
                  <Maximize2 className="h-3.5 w-3.5 text-emerald-400" />
                  <span>全屏</span>
                </>
              )}
            </button>
          </div>
        </div>

        {tabs.length === 0 ? (
          <div className="flex-1 flex flex-col items-center justify-center text-slate-400 p-8 text-center">
            <Terminal className="h-12 w-12 text-slate-600 mb-3" />
            <div className="text-sm font-medium text-slate-200">尚未打开任何 SSH 网页终端会话</div>
            <p className="text-xs text-slate-400 mt-1 max-w-md">
              前往「服务器资产清单」选择目标主机并点击「SSH 登录」，系统将自动建立安全 SSH 会话并默认开启全程操作录像。
            </p>
            <button
              onClick={() => exitFullscreenAndSwitch('assets')}
              className="mt-4 inline-flex items-center gap-1.5 px-4 py-2 rounded-lg text-xs font-semibold bg-indigo-600 hover:bg-indigo-500 text-white"
            >
              <Server className="h-3.5 w-3.5" />
              返回资产清单选择服务器
            </button>
          </div>
        ) : (
          tabs.map((tab) => (
            <WebSSHTerminal
              key={tab.id}
              tab={tab}
              active={isTerminalMode && tab.id === activeTabId}
              fullscreen={fullscreen}
              sidebarCollapsed={sidebarCollapsed}
              watermarkEnabled={sshSettingsRes?.settings.watermark_enabled ?? true}
              watermarkText={sshSettingsRes?.settings.watermark_text ?? 'OpAudit'}
              webUsername={user?.username ?? ''}
              clientIP={sshSettingsRes?.client_ip ?? ''}
              onToggleFullscreen={toggleFullscreen}
              onStateChange={handleTabStateChange}
              onReconnect={handleReconnectTab}
              onPreviewRecording={(sid) => setPlayback({ sessionId: sid })}
              onCloseTab={handleCloseTab}
            />
          ))
        )}
      </div>

      {/* ==================== TAB 3: 在线会话监控 ==================== */}
      {subTab === 'online' && (
        <div className="bg-white rounded-xl border border-slate-200 overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-200 flex items-center justify-between">
            <div className="text-sm font-semibold text-slate-800">
              当前活跃 WebSSH 会话（每 5 秒自动刷新）
            </div>
            <button
              onClick={loadActiveSessions}
              disabled={loadingActive}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-slate-100 hover:bg-slate-200 text-slate-700"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loadingActive ? 'animate-spin' : ''}`} />
              立即刷新
            </button>
          </div>

          {activeSessions.length === 0 ? (
            <div className="p-12 text-center text-sm text-slate-400">当前无在线 WebSSH 会话</div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead className="bg-slate-50 text-xs text-slate-500 border-b border-slate-200">
                  <tr>
                    <th className="text-left px-4 py-3 font-semibold">平台操作人</th>
                    <th className="text-left px-4 py-3 font-semibold">目标资产 / 主机</th>
                    <th className="text-left px-4 py-3 font-semibold">来源 IP</th>
                    <th className="text-left px-4 py-3 font-semibold">在线时长</th>
                    <th className="text-left px-4 py-3 font-semibold">命令 / 高危</th>
                    <th className="text-left px-4 py-3 font-semibold">流量 / 旁观</th>
                    {isAdmin && <th className="text-right px-4 py-3 font-semibold">管控操作</th>}
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {activeSessions.map((s) => (
                    <tr key={s.session_uid} className="hover:bg-slate-50/70">
                      <td className="px-4 py-3">
                        <div className="font-medium text-slate-900">{s.web_username}</div>
                        <div className="text-xs font-mono text-slate-400">{s.session_uid}</div>
                      </td>
                      <td className="px-4 py-3">
                        <div className="font-medium text-slate-800">{s.asset_name}</div>
                        <div className="text-xs font-mono text-indigo-600">
                          {s.remote_user}@{s.host}:{s.port}
                        </div>
                      </td>
                      <td className="px-4 py-3 text-xs font-mono text-slate-600">{s.client_ip || '-'}</td>
                      <td className="px-4 py-3 text-xs text-slate-700">{formatDuration(s.duration_sec)}</td>
                      <td className="px-4 py-3 text-xs">
                        <span className="font-mono text-slate-800">{s.command_count}</span>
                        {s.danger_count > 0 && (
                          <span className="ml-2 px-1.5 py-0.5 rounded bg-rose-100 text-rose-700 font-semibold">
                            高危 {s.danger_count}
                          </span>
                        )}
                      </td>
                      <td className="px-4 py-3 text-xs text-slate-600">
                        {formatBytes(s.output_bytes)} · {s.watcher_count} 旁观
                      </td>
                      {isAdmin && (
                        <td className="px-4 py-3 text-right">
                          <div className="inline-flex items-center gap-1.5">
                            <button
                              onClick={() => handleWatchSession(s)}
                              className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-xs font-medium bg-indigo-50 hover:bg-indigo-100 text-indigo-700 border border-indigo-200"
                            >
                              <Eye className="h-3.5 w-3.5" />
                              实时旁观
                            </button>
                            <button
                              onClick={() => handleKickSession(s)}
                              className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-xs font-medium bg-rose-50 hover:bg-rose-100 text-rose-700 border border-rose-200"
                            >
                              <Power className="h-3.5 w-3.5" />
                              强制断开
                            </button>
                          </div>
                        </td>
                      )}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {/* ==================== TAB 4: SSH 审计与录像回放 ==================== */}
      {subTab === 'audit' && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="inline-flex bg-slate-100 p-1 rounded-lg border border-slate-200">
              <button
                onClick={() => setAuditView('sessions')}
                className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium ${
                  auditView === 'sessions'
                    ? 'bg-white text-indigo-700 shadow-sm'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                <Film className="h-3.5 w-3.5" />
                SSH 会话录像 ({sessTotal})
              </button>
              <button
                onClick={() => setAuditView('commands')}
                className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium ${
                  auditView === 'commands'
                    ? 'bg-white text-indigo-700 shadow-sm'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                <ShieldAlert className="h-3.5 w-3.5" />
                SSH 命令审计流水 ({cmdTotal})
              </button>
              <button
                onClick={() => setAuditView('files')}
                className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium ${
                  auditView === 'files'
                    ? 'bg-white text-indigo-700 shadow-sm'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                <FolderOpen className="h-3.5 w-3.5" />
                SFTP 文件传输审计 ({fileTotal || stats?.file_ops_count || 0})
              </button>
            </div>

            {auditView === 'commands' && (
              <div className="flex items-center gap-2">
                <button
                  onClick={() =>
                    api.exportSSHCommands(
                      {
                        q: cmdQ || undefined,
                        web_username: cmdUser || undefined,
                        risk_level: cmdRisk || undefined,
                        action: cmdAction || undefined,
                      },
                      'csv'
                    )
                  }
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-white hover:bg-slate-50 text-slate-700 border border-slate-200"
                >
                  <Download className="h-3.5 w-3.5" />
                  导出 CSV
                </button>
              </div>
            )}

            {auditView === 'files' && (
              <div className="flex items-center gap-2">
                <button
                  onClick={() =>
                    api.exportSSHFiles({
                      q: fileQ || undefined,
                      action: fileAction || undefined,
                      status: fileStatus || undefined,
                    })
                  }
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-white hover:bg-slate-50 text-slate-700 border border-slate-200"
                >
                  <Download className="h-3.5 w-3.5" />
                  导出文件审计 CSV
                </button>
              </div>
            )}
          </div>

          {auditView === 'sessions' ? (
            <div className="bg-white rounded-xl border border-slate-200 overflow-hidden">
              <div className="p-3.5 border-b border-slate-200 flex flex-wrap items-center gap-2.5">
                <div className="relative flex-1 min-w-[200px] max-w-sm">
                  <Search className="h-4 w-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
                  <input
                    value={sessQ}
                    onChange={(e) => {
                      setSessQ(e.target.value)
                      setSessPage(1)
                    }}
                    placeholder="搜索资产名、主机 IP、操作人、SSH 账号..."
                    className="w-full pl-9 pr-3 py-1.5 rounded-lg border border-slate-200 text-xs focus:outline-none focus:ring-2 focus:ring-indigo-500"
                  />
                </div>
                <select
                  value={sessStatus}
                  onChange={(e) => {
                    setSessStatus(e.target.value)
                    setSessPage(1)
                  }}
                  className="px-2.5 py-1.5 rounded-lg border border-slate-200 text-xs bg-white"
                >
                  <option value="">全部状态</option>
                  <option value="active">在线中</option>
                  <option value="closed">已归档</option>
                  <option value="kicked">已被踢断</option>
                  <option value="failed">连接失败</option>
                </select>
                <label className="inline-flex items-center gap-1.5 text-xs text-slate-600 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={sessOnlyDanger}
                    onChange={(e) => {
                      setSessOnlyDanger(e.target.checked)
                      setSessPage(1)
                    }}
                    className="rounded border-slate-300 text-indigo-600"
                  />
                  仅看含高危操作
                </label>
                <button
                  onClick={loadSessions}
                  disabled={loadingSessions}
                  className="ml-auto inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-xs bg-slate-100 hover:bg-slate-200 text-slate-700"
                >
                  <RefreshCw className={`h-3.5 w-3.5 ${loadingSessions ? 'animate-spin' : ''}`} />
                  刷新
                </button>
              </div>

              <div className="overflow-x-auto">
                <table className="w-full text-sm">
                  <thead className="bg-slate-50 text-xs text-slate-500 border-b border-slate-200">
                    <tr>
                      <th className="text-left px-4 py-3 font-semibold">平台操作人</th>
                      <th className="text-left px-4 py-3 font-semibold">目标资产 / 主机</th>
                      <th className="text-left px-4 py-3 font-semibold">状态</th>
                      <th className="text-left px-4 py-3 font-semibold">登录时间 / 时长</th>
                      <th className="text-left px-4 py-3 font-semibold">命令 / 高危</th>
                      <th className="text-left px-4 py-3 font-semibold">录像体积</th>
                      <th className="text-right px-4 py-3 font-semibold">操作</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {sessions.length === 0 ? (
                      <tr>
                        <td colSpan={7} className="px-4 py-10 text-center text-xs text-slate-400">
                          暂无 SSH 审计会话记录
                        </td>
                      </tr>
                    ) : (
                      sessions.map((s) => (
                        <tr key={s.id} className="hover:bg-slate-50/70">
                          <td className="px-4 py-3">
                            <div className="font-medium text-slate-900">{s.web_username}</div>
                            <div className="text-xs text-slate-400 font-mono">{s.client_ip || '-'}</div>
                          </td>
                          <td className="px-4 py-3">
                            <div className="font-medium text-slate-800">{s.asset_name}</div>
                            <div className="text-xs font-mono text-indigo-600">
                              {s.remote_user}@{s.host}:{s.port}
                            </div>
                          </td>
                          <td className="px-4 py-3">
                            <span
                              className={`inline-flex px-2 py-0.5 rounded-full text-xs font-medium border ${sessionStatusBadge(
                                s.status
                              )}`}
                            >
                              {sessionStatusText(s.status)}
                            </span>
                            {s.kicked_by && (
                              <div className="text-[11px] text-rose-600 mt-0.5">操作员: {s.kicked_by}</div>
                            )}
                            {s.error_msg && (
                              <div className="text-[11px] text-amber-700 mt-0.5 max-w-[200px] truncate" title={s.error_msg}>
                                {s.error_msg}
                              </div>
                            )}
                          </td>
                          <td className="px-4 py-3 text-xs text-slate-600">
                            <div>{formatDateTime(s.started_at)}</div>
                            <div className="text-slate-400">时长 {formatDuration(s.duration_sec)}</div>
                          </td>
                          <td className="px-4 py-3 text-xs">
                            <span className="font-mono text-slate-800">{s.command_count} 条</span>
                            {s.danger_count > 0 && (
                              <span className="ml-1.5 px-1.5 py-0.5 rounded bg-rose-100 text-rose-700 font-semibold">
                                高危 {s.danger_count}
                              </span>
                            )}
                          </td>
                          <td className="px-4 py-3 text-xs text-slate-600">
                            <div className="flex items-center gap-1.5">
                              <span>{formatBytes(s.file_size)}</span>
                              {s.storage_backend === 's3' && (
                                <span className="px-1.5 py-0.5 rounded bg-sky-50 text-sky-700 border border-sky-200 text-[10px] font-semibold">
                                  S3
                                </span>
                              )}
                            </div>
                          </td>
                          <td className="px-4 py-3 text-right">
                            <div className="inline-flex items-center gap-1.5">
                              {s.status !== 'failed' && (
                                <button
                                  onClick={() => setPlayback({ sessionId: s.id })}
                                  className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-xs font-medium bg-indigo-50 hover:bg-indigo-100 text-indigo-700 border border-indigo-200"
                                >
                                  <Play className="h-3.5 w-3.5" />
                                  回放审计
                                </button>
                              )}
                              {isAdmin && (
                                <button
                                  onClick={() => handleDeleteSession(s)}
                                  className="p-1.5 rounded-lg text-slate-400 hover:text-rose-600 hover:bg-rose-50"
                                  title="删除会话"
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

              {sessTotal > 20 && (
                <div className="px-4 py-3 border-t border-slate-200 flex items-center justify-between text-xs text-slate-500">
                  <span>共 {sessTotal} 条会话</span>
                  <div className="flex items-center gap-2">
                    <button
                      disabled={sessPage <= 1}
                      onClick={() => setSessPage((p) => p - 1)}
                      className="px-2.5 py-1 rounded border border-slate-200 disabled:opacity-40"
                    >
                      上一页
                    </button>
                    <span>第 {sessPage} 页</span>
                    <button
                      disabled={sessPage * 20 >= sessTotal}
                      onClick={() => setSessPage((p) => p + 1)}
                      className="px-2.5 py-1 rounded border border-slate-200 disabled:opacity-40"
                    >
                      下一页
                    </button>
                  </div>
                </div>
              )}
            </div>
          ) : auditView === 'commands' ? (
            <div className="bg-white rounded-xl border border-slate-200 overflow-hidden">
              <div className="p-3.5 border-b border-slate-200 flex flex-wrap items-center gap-2.5">
                <div className="relative flex-1 min-w-[200px] max-w-sm">
                  <Search className="h-4 w-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
                  <input
                    value={cmdQ}
                    onChange={(e) => {
                      setCmdQ(e.target.value)
                      setCmdPage(1)
                    }}
                    placeholder="搜索命令文本、主机、规则 ID..."
                    className="w-full pl-9 pr-3 py-1.5 rounded-lg border border-slate-200 text-xs focus:outline-none focus:ring-2 focus:ring-indigo-500"
                  />
                </div>
                <input
                  value={cmdUser}
                  onChange={(e) => {
                    setCmdUser(e.target.value)
                    setCmdPage(1)
                  }}
                  placeholder="平台用户"
                  className="w-28 px-2.5 py-1.5 rounded-lg border border-slate-200 text-xs"
                />
                <select
                  value={cmdRisk}
                  onChange={(e) => {
                    setCmdRisk(e.target.value)
                    setCmdPage(1)
                  }}
                  className="px-2.5 py-1.5 rounded-lg border border-slate-200 text-xs bg-white"
                >
                  <option value="">全部风险级别</option>
                  <option value="CRITICAL">CRITICAL</option>
                  <option value="HIGH">HIGH</option>
                  <option value="MEDIUM">MEDIUM</option>
                  <option value="NORMAL">NORMAL</option>
                </select>
                <select
                  value={cmdAction}
                  onChange={(e) => {
                    setCmdAction(e.target.value)
                    setCmdPage(1)
                  }}
                  className="px-2.5 py-1.5 rounded-lg border border-slate-200 text-xs bg-white"
                >
                  <option value="">全部动作</option>
                  <option value="BLOCK">BLOCK (拦截)</option>
                  <option value="ALERT">ALERT (告警)</option>
                  <option value="ALLOW">ALLOW (放行)</option>
                </select>
                <button
                  onClick={loadCommands}
                  disabled={loadingCommands}
                  className="ml-auto inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-xs bg-slate-100 hover:bg-slate-200 text-slate-700"
                >
                  <RefreshCw className={`h-3.5 w-3.5 ${loadingCommands ? 'animate-spin' : ''}`} />
                  刷新
                </button>
              </div>

              <div className="overflow-x-auto">
                <table className="w-full text-sm">
                  <thead className="bg-slate-50 text-xs text-slate-500 border-b border-slate-200">
                    <tr>
                      <th className="text-left px-4 py-3 font-semibold">执行时间</th>
                      <th className="text-left px-4 py-3 font-semibold">操作人 / 目标主机</th>
                      <th className="text-left px-4 py-3 font-semibold">执行命令</th>
                      <th className="text-left px-4 py-3 font-semibold">风险 / 动作</th>
                      <th className="text-right px-4 py-3 font-semibold">录像定位</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {commands.length === 0 ? (
                      <tr>
                        <td colSpan={5} className="px-4 py-10 text-center text-xs text-slate-400">
                          暂无 SSH 命令审计记录
                        </td>
                      </tr>
                    ) : (
                      commands.map((c) => (
                        <tr key={c.id} className="hover:bg-slate-50/70">
                          <td className="px-4 py-2.5 text-xs text-slate-600 whitespace-nowrap">
                            {formatDateTime(c.executed_at)}
                          </td>
                          <td className="px-4 py-2.5 text-xs">
                            <div className="font-medium text-slate-900">{c.web_username}</div>
                            <div className="font-mono text-slate-500">
                              {c.remote_user}@{c.host}
                            </div>
                          </td>
                          <td className="px-4 py-2.5">
                            <code className="text-xs font-mono bg-slate-100 text-slate-800 px-2 py-1 rounded break-all">
                              {c.command}
                            </code>
                            {c.matched_rule && (
                              <span className="ml-2 text-[11px] font-mono text-slate-500">
                                [{c.matched_rule}]
                              </span>
                            )}
                          </td>
                          <td className="px-4 py-2.5 text-xs whitespace-nowrap">
                            <span
                              className={`inline-flex px-2 py-0.5 rounded text-[11px] font-semibold border ${riskBadgeClass(
                                c.risk_level
                              )}`}
                            >
                              {c.risk_level}
                            </span>
                            {c.action !== 'ALLOW' && (
                              <span
                                className={`ml-1.5 inline-flex px-2 py-0.5 rounded text-[11px] font-semibold ${
                                  c.action === 'BLOCK'
                                    ? 'bg-rose-600 text-white'
                                    : 'bg-amber-500 text-white'
                                }`}
                              >
                                {c.action === 'BLOCK' ? '已阻断' : '告警'}
                              </span>
                            )}
                          </td>
                          <td className="px-4 py-2.5 text-right whitespace-nowrap">
                            <button
                              onClick={() => setPlayback({ sessionId: c.session_id, seek: c.rel_sec })}
                              className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg text-xs font-medium text-indigo-700 bg-indigo-50 hover:bg-indigo-100 border border-indigo-200"
                            >
                              <Play className="h-3 w-3" />
                              {formatRelSec(c.rel_sec)}
                            </button>
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>

              {cmdTotal > 30 && (
                <div className="px-4 py-3 border-t border-slate-200 flex items-center justify-between text-xs text-slate-500">
                  <span>共 {cmdTotal} 条命令</span>
                  <div className="flex items-center gap-2">
                    <button
                      disabled={cmdPage <= 1}
                      onClick={() => setCmdPage((p) => p - 1)}
                      className="px-2.5 py-1 rounded border border-slate-200 disabled:opacity-40"
                    >
                      上一页
                    </button>
                    <span>第 {cmdPage} 页</span>
                    <button
                      disabled={cmdPage * 30 >= cmdTotal}
                      onClick={() => setCmdPage((p) => p + 1)}
                      className="px-2.5 py-1 rounded border border-slate-200 disabled:opacity-40"
                    >
                      下一页
                    </button>
                  </div>
                </div>
              )}
            </div>
          ) : (
            <div className="bg-white rounded-xl border border-slate-200 overflow-hidden">
              <div className="p-3.5 border-b border-slate-200 flex flex-wrap items-center gap-2.5">
                <div className="relative flex-1 min-w-[200px] max-w-sm">
                  <Search className="h-4 w-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
                  <input
                    value={fileQ}
                    onChange={(e) => {
                      setFileQ(e.target.value)
                      setFilePage(1)
                    }}
                    placeholder="搜索文件路径、操作人、目标主机、SHA256..."
                    className="w-full pl-9 pr-3 py-1.5 rounded-lg border border-slate-200 text-xs focus:outline-none focus:ring-2 focus:ring-indigo-500"
                  />
                </div>
                <select
                  value={fileAction}
                  onChange={(e) => {
                    setFileAction(e.target.value)
                    setFilePage(1)
                  }}
                  className="px-2.5 py-1.5 rounded-lg border border-slate-200 text-xs bg-white"
                >
                  <option value="">全部操作类型</option>
                  <option value="UPLOAD">UPLOAD (上传)</option>
                  <option value="DOWNLOAD">DOWNLOAD (下载)</option>
                  <option value="MKDIR">MKDIR (新建目录)</option>
                  <option value="RENAME">RENAME (重命名)</option>
                  <option value="DELETE">DELETE (删除)</option>
                </select>
                <select
                  value={fileStatus}
                  onChange={(e) => {
                    setFileStatus(e.target.value)
                    setFilePage(1)
                  }}
                  className="px-2.5 py-1.5 rounded-lg border border-slate-200 text-xs bg-white"
                >
                  <option value="">全部状态</option>
                  <option value="success">成功</option>
                  <option value="blocked">已拦截 (高危路径)</option>
                  <option value="failed">失败</option>
                </select>
                <button
                  onClick={loadFileLogs}
                  disabled={loadingFiles}
                  className="ml-auto inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-xs bg-slate-100 hover:bg-slate-200 text-slate-700"
                >
                  <RefreshCw className={`h-3.5 w-3.5 ${loadingFiles ? 'animate-spin' : ''}`} />
                  刷新
                </button>
              </div>

              <div className="overflow-x-auto">
                <table className="w-full text-sm">
                  <thead className="bg-slate-50 text-xs text-slate-500 border-b border-slate-200">
                    <tr>
                      <th className="text-left px-4 py-3 font-semibold">发生时间</th>
                      <th className="text-left px-4 py-3 font-semibold">操作人 / 目标主机</th>
                      <th className="text-left px-4 py-3 font-semibold">操作</th>
                      <th className="text-left px-4 py-3 font-semibold">远程路径 / 摘要</th>
                      <th className="text-left px-4 py-3 font-semibold">体积</th>
                      <th className="text-left px-4 py-3 font-semibold">状态</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {fileLogs.length === 0 ? (
                      <tr>
                        <td colSpan={6} className="px-4 py-10 text-center text-xs text-slate-400">
                          暂无 SFTP 文件传输审计记录（在 WebSSH 终端右上角点击「SFTP 文件」操作将自动留痕）
                        </td>
                      </tr>
                    ) : (
                      fileLogs.map((f) => (
                        <tr key={f.id} className="hover:bg-slate-50/70">
                          <td className="px-4 py-2.5 text-xs text-slate-600 whitespace-nowrap">
                            {formatDateTime(f.occurred_at)}
                          </td>
                          <td className="px-4 py-2.5 text-xs">
                            <div className="font-medium text-slate-900">{f.web_username}</div>
                            <div className="font-mono text-slate-500">
                              {f.remote_user}@{f.host}
                            </div>
                          </td>
                          <td className="px-4 py-2.5 text-xs whitespace-nowrap">
                            <span
                              className={`inline-flex px-2 py-0.5 rounded text-[11px] font-semibold border ${fileActionBadge(
                                f.action
                              )}`}
                            >
                              {f.action}
                            </span>
                          </td>
                          <td className="px-4 py-2.5 text-xs">
                            <div className="font-mono text-slate-800 break-all">
                              {f.path}
                              {f.target_path ? ` → ${f.target_path}` : ''}
                            </div>
                            {f.sha256 && (
                              <div className="text-[11px] font-mono text-slate-400 mt-0.5" title={f.sha256}>
                                SHA256: {f.sha256.slice(0, 16)}...
                              </div>
                            )}
                            {f.error_msg && (
                              <div className="text-[11px] text-rose-600 mt-0.5">{f.error_msg}</div>
                            )}
                          </td>
                          <td className="px-4 py-2.5 text-xs text-slate-600 whitespace-nowrap">
                            {f.file_size > 0 ? formatBytes(f.file_size) : '-'}
                          </td>
                          <td className="px-4 py-2.5 text-xs whitespace-nowrap">
                            <span
                              className={`inline-flex px-2 py-0.5 rounded text-[11px] font-semibold border ${fileStatusBadge(
                                f.status
                              )}`}
                            >
                              {f.status === 'success' ? '成功' : f.status === 'blocked' ? '已拦截' : '失败'}
                            </span>
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>

              {fileTotal > 30 && (
                <div className="px-4 py-3 border-t border-slate-200 flex items-center justify-between text-xs text-slate-500">
                  <span>共 {fileTotal} 条文件操作记录</span>
                  <div className="flex items-center gap-2">
                    <button
                      disabled={filePage <= 1}
                      onClick={() => setFilePage((p) => p - 1)}
                      className="px-2.5 py-1 rounded border border-slate-200 disabled:opacity-40"
                    >
                      上一页
                    </button>
                    <span>第 {filePage} 页</span>
                    <button
                      disabled={filePage * 30 >= fileTotal}
                      onClick={() => setFilePage((p) => p + 1)}
                      className="px-2.5 py-1 rounded border border-slate-200 disabled:opacity-40"
                    >
                      下一页
                    </button>
                  </div>
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {/* ==================== 弹窗 1: 新增/编辑 SSH 服务器资产 ==================== */}
      {assetModalOpen && (
        <div className="fixed inset-0 z-50 bg-slate-900/60 flex items-center justify-center p-4">
          <div className="bg-white rounded-2xl shadow-2xl w-full max-w-xl border border-slate-200 overflow-hidden max-h-[92vh] flex flex-col">
            <div className="px-5 py-4 border-b border-slate-200 flex items-center justify-between">
              <h3 className="text-base font-semibold text-slate-900">
                {assetForm.id ? '编辑 SSH 服务器资产' : '新增 SSH 服务器资产'}
              </h3>
              <button onClick={() => setAssetModalOpen(false)} className="text-slate-400 hover:text-slate-600">
                <X className="h-5 w-5" />
              </button>
            </div>
            <form onSubmit={handleSaveAsset} className="p-5 space-y-4 overflow-y-auto">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">资产名称 *</label>
                  <input
                    required
                    value={assetForm.name}
                    onChange={(e) => setAssetForm({ ...assetForm, name: e.target.value })}
                    placeholder="如：生产核心库 prod-db-01"
                    className="w-full px-3 py-2 rounded-lg border border-slate-300 text-sm focus:outline-none focus:ring-2 focus:ring-indigo-500"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">分组</label>
                  <input
                    value={assetForm.group_name}
                    onChange={(e) => setAssetForm({ ...assetForm, group_name: e.target.value })}
                    placeholder="default / prod / db"
                    className="w-full px-3 py-2 rounded-lg border border-slate-300 text-sm focus:outline-none focus:ring-2 focus:ring-indigo-500"
                  />
                </div>
              </div>

              <div className="grid grid-cols-3 gap-3.5">
                <div className="col-span-2">
                  <label className="block text-xs font-medium text-slate-700 mb-1">服务器地址 (IP / 域名) *</label>
                  <input
                    required
                    value={assetForm.host}
                    onChange={(e) => setAssetForm({ ...assetForm, host: e.target.value })}
                    placeholder="10.0.12.11"
                    className="w-full px-3 py-2 rounded-lg border border-slate-300 text-sm font-mono focus:outline-none focus:ring-2 focus:ring-indigo-500"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">SSH 端口</label>
                  <input
                    type="number"
                    min={1}
                    max={65535}
                    value={assetForm.port}
                    onChange={(e) => setAssetForm({ ...assetForm, port: Number(e.target.value) })}
                    className="w-full px-3 py-2 rounded-lg border border-slate-300 text-sm font-mono focus:outline-none focus:ring-2 focus:ring-indigo-500"
                  />
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">SSH 登录用户名 *</label>
                  <input
                    required
                    value={assetForm.username}
                    onChange={(e) => setAssetForm({ ...assetForm, username: e.target.value })}
                    placeholder="root / ops / ubuntu"
                    className="w-full px-3 py-2 rounded-lg border border-slate-300 text-sm font-mono focus:outline-none focus:ring-2 focus:ring-indigo-500"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">认证方式</label>
                  <select
                    value={assetForm.auth_type}
                    onChange={(e) => setAssetForm({ ...assetForm, auth_type: e.target.value as SSHAuthType })}
                    className="w-full px-3 py-2 rounded-lg border border-slate-300 text-sm bg-white focus:outline-none focus:ring-2 focus:ring-indigo-500"
                  >
                    <option value="password">托管密码（AES-256-GCM 加密存储）</option>
                    <option value="private_key">托管私钥（PEM 加密存储）</option>
                    <option value="manual">每次登录时手动输入凭证（不存库）</option>
                  </select>
                </div>
              </div>

              {assetForm.auth_type === 'password' && (
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">
                    SSH 密码 {assetForm.id ? '（留空则保持原加密密码不变）' : '*'}
                  </label>
                  <input
                    type="password"
                    required={!assetForm.id}
                    value={assetForm.secret}
                    onChange={(e) => setAssetForm({ ...assetForm, secret: e.target.value })}
                    placeholder="输入登录密码"
                    className="w-full px-3 py-2 rounded-lg border border-slate-300 text-sm focus:outline-none focus:ring-2 focus:ring-indigo-500"
                  />
                </div>
              )}

              {assetForm.auth_type === 'private_key' && (
                <div className="space-y-3">
                  <div>
                    <label className="block text-xs font-medium text-slate-700 mb-1">
                      SSH 私钥内容 (PEM) {assetForm.id ? '（留空则保持原私钥不变）' : '*'}
                    </label>
                    <textarea
                      rows={4}
                      required={!assetForm.id}
                      value={assetForm.secret}
                      onChange={(e) => setAssetForm({ ...assetForm, secret: e.target.value })}
                      placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"
                      className="w-full px-3 py-2 rounded-lg border border-slate-300 text-xs font-mono focus:outline-none focus:ring-2 focus:ring-indigo-500"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-medium text-slate-700 mb-1">私钥口令 Passphrase（可选）</label>
                    <input
                      type="password"
                      value={assetForm.passphrase}
                      onChange={(e) => setAssetForm({ ...assetForm, passphrase: e.target.value })}
                      className="w-full px-3 py-2 rounded-lg border border-slate-300 text-sm"
                    />
                  </div>
                </div>
              )}

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">备注说明</label>
                  <input
                    value={assetForm.description}
                    onChange={(e) => setAssetForm({ ...assetForm, description: e.target.value })}
                    placeholder="用途说明或负责人信息"
                    className="w-full px-3 py-2 rounded-lg border border-slate-300 text-sm"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">
                    关联 Agent ID（反向隧道穿透可选）
                  </label>
                  <input
                    value={assetForm.agent_id}
                    onChange={(e) => setAssetForm({ ...assetForm, agent_id: e.target.value })}
                    placeholder="留空直连，或填已在线 Agent ID"
                    list="online-agent-tunnels"
                    className="w-full px-3 py-2 rounded-lg border border-slate-300 text-sm font-mono"
                  />
                  {sshSettingsRes?.online_tunnels && sshSettingsRes.online_tunnels.length > 0 && (
                    <datalist id="online-agent-tunnels">
                      {sshSettingsRes.online_tunnels.map((aid) => (
                        <option key={aid} value={aid} />
                      ))}
                    </datalist>
                  )}
                </div>
              </div>

              <div className="p-3 rounded-xl bg-slate-50 border border-slate-200 space-y-2">
                <label className="flex items-center gap-2 text-xs text-slate-700 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={assetForm.use_agent_tunnel}
                    onChange={(e) => setAssetForm({ ...assetForm, use_agent_tunnel: e.target.checked })}
                    className="rounded border-slate-300 text-indigo-600"
                  />
                  <span>
                    <strong>启用 Agent 反向 SSH 隧道</strong>（通过 Agent 主动建立的出站加密隧道接入内网主机，免开放服务器 SSH 端口）
                  </span>
                </label>
                <label className="flex items-center gap-2 text-xs text-slate-700 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={assetForm.block_dangerous}
                    onChange={(e) => setAssetForm({ ...assetForm, block_dangerous: e.target.checked })}
                    className="rounded border-slate-300 text-indigo-600"
                  />
                  <span>
                    <strong>开启 WebSSH 高危命令拦截</strong>（联动 rules.yaml 规则在回车前直接拦截危险命令）
                  </span>
                </label>
                <label className="flex items-center gap-2 text-xs text-slate-700 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={assetForm.allow_viewer}
                    onChange={(e) => setAssetForm({ ...assetForm, allow_viewer: e.target.checked })}
                    className="rounded border-slate-300 text-indigo-600"
                  />
                  <span>
                    <strong>授权普通用户 (viewer) 可见并登录该资产</strong>（未勾选时仅管理员可登录）
                  </span>
                </label>
              </div>

              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setAssetModalOpen(false)}
                  className="px-4 py-2 rounded-lg text-sm font-medium text-slate-700 hover:bg-slate-100"
                >
                  取消
                </button>
                <button
                  type="submit"
                  disabled={savingAsset}
                  className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg text-sm font-semibold bg-indigo-600 hover:bg-indigo-700 text-white disabled:opacity-50"
                >
                  <CheckCircle2 className="h-4 w-4" />
                  {savingAsset ? '保存中...' : '保存资产'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* ==================== 弹窗 2: 手动输密登录 / 管理员快速直连 ==================== */}
      {connectModal && (
        <div className="fixed inset-0 z-50 bg-slate-900/60 flex items-center justify-center p-4">
          <div className="bg-white rounded-2xl shadow-2xl w-full max-w-md border border-slate-200 overflow-hidden">
            <div className="px-5 py-4 border-b border-slate-200 flex items-center justify-between">
              <h3 className="text-base font-semibold text-slate-900">
                {connectModal.mode === 'asset_manual' && connectModal.asset
                  ? `登录资产：${connectModal.asset.name}`
                  : '快速 SSH 直连'}
              </h3>
              <button onClick={() => setConnectModal(null)} className="text-slate-400 hover:text-slate-600">
                <X className="h-5 w-5" />
              </button>
            </div>
            <form onSubmit={handleSubmitConnectModal} className="p-5 space-y-4">
              {connectModal.mode === 'quick' ? (
                <div className="grid grid-cols-3 gap-3">
                  <div className="col-span-2">
                    <label className="block text-xs font-medium text-slate-700 mb-1">服务器地址 *</label>
                    <input
                      required
                      value={connHost}
                      onChange={(e) => setConnHost(e.target.value)}
                      placeholder="127.0.0.1"
                      className="w-full px-3 py-2 rounded-lg border border-slate-300 text-sm font-mono"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-medium text-slate-700 mb-1">端口</label>
                    <input
                      type="number"
                      min={1}
                      max={65535}
                      value={connPort}
                      onChange={(e) => setConnPort(Number(e.target.value))}
                      className="w-full px-3 py-2 rounded-lg border border-slate-300 text-sm font-mono"
                    />
                  </div>
                </div>
              ) : (
                <div className="px-3 py-2 rounded-lg bg-slate-50 border border-slate-200 text-xs font-mono text-slate-700">
                  目标：{connectModal.asset?.host}:{connectModal.asset?.port}
                </div>
              )}

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">SSH 用户名 *</label>
                  <input
                    required
                    value={connUser}
                    onChange={(e) => setConnUser(e.target.value)}
                    className="w-full px-3 py-2 rounded-lg border border-slate-300 text-sm font-mono"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">认证方式</label>
                  <select
                    value={connAuthType}
                    onChange={(e) => setConnAuthType(e.target.value as 'password' | 'private_key')}
                    className="w-full px-3 py-2 rounded-lg border border-slate-300 text-sm bg-white"
                  >
                    <option value="password">密码</option>
                    <option value="private_key">私钥 (PEM)</option>
                  </select>
                </div>
              </div>

              {connAuthType === 'password' ? (
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">SSH 密码 *（仅本次内存连接使用，不落库）</label>
                  <input
                    type="password"
                    required
                    autoFocus
                    value={connSecret}
                    onChange={(e) => setConnSecret(e.target.value)}
                    className="w-full px-3 py-2 rounded-lg border border-slate-300 text-sm"
                  />
                </div>
              ) : (
                <div className="space-y-3">
                  <div>
                    <label className="block text-xs font-medium text-slate-700 mb-1">SSH 私钥 (PEM) *</label>
                    <textarea
                      rows={4}
                      required
                      value={connSecret}
                      onChange={(e) => setConnSecret(e.target.value)}
                      className="w-full px-3 py-2 rounded-lg border border-slate-300 text-xs font-mono"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-medium text-slate-700 mb-1">私钥口令（可选）</label>
                    <input
                      type="password"
                      value={connPassphrase}
                      onChange={(e) => setConnPassphrase(e.target.value)}
                      className="w-full px-3 py-2 rounded-lg border border-slate-300 text-sm"
                    />
                  </div>
                </div>
              )}

              {connectModal.mode === 'quick' && (
                <label className="flex items-center gap-2 text-xs text-slate-700 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={connBlockDanger}
                    onChange={(e) => setConnBlockDanger(e.target.checked)}
                    className="rounded border-slate-300 text-indigo-600"
                  />
                  启用高危命令实时阻断保护
                </label>
              )}

              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setConnectModal(null)}
                  className="px-4 py-2 rounded-lg text-sm font-medium text-slate-700 hover:bg-slate-100"
                >
                  取消
                </button>
                <button
                  type="submit"
                  disabled={connecting}
                  className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg text-sm font-semibold bg-indigo-600 hover:bg-indigo-700 text-white disabled:opacity-50"
                >
                  <Terminal className="h-4 w-4" />
                  {connecting ? '正在连接...' : '进入网页终端'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* ==================== 弹窗 3: SSH 审计录像回放 ==================== */}
      {playback && (
        <SSHAsciinemaModal
          sessionId={playback.sessionId}
          initialSeek={playback.seek}
          onClose={() => setPlayback(null)}
        />
      )}

      {/* ==================== 弹窗 4: 终端水印与实时告警通知设置 ==================== */}
      {settingsModalOpen && (
        <NotifySettingsModal
          settings={
            sshSettingsRes?.settings ?? {
              watermark_enabled: true,
              watermark_text: 'OpAudit',
            }
          }
          onSettingsUpdated={(nextSettings) => {
            setSSHSettingsRes((prev) =>
              prev
                ? { ...prev, settings: nextSettings }
                : {
                    settings: nextSettings,
                    gateway_enabled: false,
                    gateway_addr: '',
                    gateway_port: 0,
                    client_ip: '',
                    online_tunnels: [],
                  }
            )
          }}
          onClose={() => setSettingsModalOpen(false)}
        />
      )}
    </div>
  )
}
