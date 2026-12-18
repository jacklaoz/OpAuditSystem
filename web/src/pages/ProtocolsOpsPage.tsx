import React, { useCallback, useEffect, useRef, useState } from 'react'
import { Terminal as XTerm } from '@xterm/xterm'
import { FitAddon } from '@xterm/addon-fit'
import '@xterm/xterm/css/xterm.css'
import {
  Box,
  Database,
  Download,
  KeyRound,
  Layers,
  Monitor,
  Play,
  Plus,
  RefreshCw,
  RotateCw,
  Terminal,
  Trash2,
  X,
} from 'lucide-react'
import { api } from '../api'
import { useAuth } from '../context/AuthContext'
import type {
  BatchJob,
  BatchJobResult,
  CredentialRotationLog,
  DBAsset,
  DBAuditLog,
  DBExecResult,
  DesktopAsset,
  DesktopSession,
  K8sCluster,
  K8sPodSummary,
  SSHAsset,
} from '../types'
import { formatBytes, formatDateTime, formatDuration } from '../utils/format'

type TabKey = 'db' | 'k8s' | 'desktop' | 'batch' | 'rotate'

export function ProtocolsOpsPage() {
  const { isAdmin } = useAuth()
  const [tab, setTab] = useState<TabKey>('db')
  const [toast, setToast] = useState<{ ok: boolean; text: string } | null>(null)

  const flash = useCallback((ok: boolean, text: string) => {
    setToast({ ok, text })
    window.setTimeout(() => setToast((cur) => (cur?.text === text ? null : cur)), 4500)
  }, [])

  // 1. DB state
  const [dbAssets, setDBAssets] = useState<DBAsset[]>([])
  const [dbLogs, setDBLogs] = useState<DBAuditLog[]>([])
  const [selDB, setSelDB] = useState<number>(0)
  const [stmt, setStmt] = useState('SELECT 1;')
  const [dbRes, setDBRes] = useState<DBExecResult | null>(null)
  const [execBusy, setExecBusy] = useState(false)
  const [dbForm, setDBForm] = useState({ name: '', engine: 'mysql', host: '127.0.0.1', port: 3306, database_name: '', username: 'root', password: '', allow_viewer: false })

  // 2. K8s state
  const [clusters, setClusters] = useState<K8sCluster[]>([])
  const [selCluster, setSelCluster] = useState<number>(0)
  const [namespaces, setNamespaces] = useState<string[]>([])
  const [selNs, setSelNs] = useState('default')
  const [pods, setPods] = useState<K8sPodSummary[]>([])
  const [k8sForm, setK8sForm] = useState({ name: '', api_server: '', kubeconfig: '', default_namespace: 'default', allow_viewer: false })
  const [k8sModal, setK8sModal] = useState<{ ticket: string; title: string } | null>(null)
  const k8sTermHostRef = useRef<HTMLDivElement | null>(null)

  // 3. Desktop state
  const [desktopAssets, setDesktopAssets] = useState<DesktopAsset[]>([])
  const [desktopSessions, setDesktopSessions] = useState<DesktopSession[]>([])
  const [defaultGuacd, setDefaultGuacd] = useState('127.0.0.1:4822')
  const [deskForm, setDeskForm] = useState({ name: '', protocol: 'rdp', host: '', port: 3389, username: 'Administrator', password: '', domain: '', guacd_addr: '', allow_viewer: false })
  const [activeDesktop, setActiveDesktop] = useState<{ asset: DesktopAsset; ticket: string; status: string } | null>(null)
  const deskWsRef = useRef<WebSocket | null>(null)

  // 4. Batch & Rotate state
  const [sshAssets, setSSHAssets] = useState<SSHAsset[]>([])
  const [batchJobs, setBatchJobs] = useState<BatchJob[]>([])
  const [batchDetail, setBatchDetail] = useState<{ job: BatchJob; results: BatchJobResult[] } | null>(null)
  const [batchName, setBatchName] = useState('')
  const [batchType, setBatchType] = useState<'command' | 'script'>('command')
  const [batchContent, setBatchContent] = useState('uname -a && uptime')
  const [batchSelIds, setBatchSelIds] = useState<number[]>([])
  const [runningBatch, setRunningBatch] = useState(false)

  const [rotLogs, setRotLogs] = useState<CredentialRotationLog[]>([])
  const [rotatingId, setRotatingId] = useState<number | null>(null)

  const loadDB = useCallback(async () => {
    try {
      const [a, l] = await Promise.all([api.listDBAssets(), api.listDBAuditLogs({ page_size: 30 })])
      setDBAssets(a.items || [])
      setDBLogs(l.items || [])
      if (!selDB && a.items?.length) setSelDB(a.items[0].id)
    } catch {
      // ignore
    }
  }, [selDB])

  const loadK8s = useCallback(async () => {
    try {
      const res = await api.listK8sClusters()
      setClusters(res.items || [])
    } catch {
      // ignore
    }
  }, [])

  const loadDesktop = useCallback(async () => {
    try {
      const [a, s] = await Promise.all([api.listDesktopAssets(), api.listDesktopSessions()])
      setDesktopAssets(a.items || [])
      setDefaultGuacd(a.default_guacd_addr || '127.0.0.1:4822')
      setDesktopSessions(s.items || [])
    } catch {
      // ignore
    }
  }, [])

  const loadOps = useCallback(async () => {
    try {
      const [aRes, jRes, rRes] = await Promise.all([
        api.listSSHAssets(),
        isAdmin ? api.listBatchJobs() : Promise.resolve({ items: [] }),
        isAdmin ? api.listRotationLogs() : Promise.resolve({ items: [] }),
      ])
      setSSHAssets(aRes.items || [])
      setBatchJobs(jRes.items || [])
      setRotLogs(rRes.items || [])
    } catch {
      // ignore
    }
  }, [isAdmin])

  useEffect(() => {
    if (tab === 'db') loadDB()
    else if (tab === 'k8s') loadK8s()
    else if (tab === 'desktop') loadDesktop()
    else loadOps()
  }, [tab, loadDB, loadK8s, loadDesktop, loadOps])

  // K8s Exec 弹窗终端挂载
  useEffect(() => {
    if (!k8sModal || !k8sTermHostRef.current) return
    const term = new XTerm({ fontSize: 14, cursorBlink: true, theme: { background: '#0d1117', foreground: '#e6edf3' } })
    const fit = new FitAddon()
    term.loadAddon(fit)
    term.open(k8sTermHostRef.current)
    fit.fit()

    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:'
    const ws = new WebSocket(`${proto}//${window.location.host}/api/v1/k8s/ws?ticket=${encodeURIComponent(k8sModal.ticket)}`)
    ws.onmessage = (ev) => {
      try {
        const msg = JSON.parse(ev.data)
        if (msg.type === 'output' && msg.data) term.write(msg.data)
        else if (msg.type === 'status' && msg.message) term.writeln(`\r\n\x1b[36m[${msg.state}] ${msg.message}\x1b[0m`)
      } catch {
        // ignore
      }
    }
    term.onData((data) => {
      if (ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify({ type: 'input', data }))
    })
    return () => {
      ws.close()
      term.dispose()
    }
  }, [k8sModal])

  // 清理桌面 WebSocket
  useEffect(() => {
    return () => {
      deskWsRef.current?.close()
    }
  }, [])

  const handleExecDB = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!selDB) return
    setExecBusy(true)
    setDBRes(null)
    try {
      const res = await api.executeDBStatement(selDB, stmt)
      setDBRes(res.result)
      flash(true, `执行完成 (${res.result.duration_ms}ms，返回/影响 ${res.result.affected_rows} 行)`)
      loadDB()
    } catch (err) {
      flash(false, err instanceof Error ? err.message : '执行失败')
      loadDB()
    } finally {
      setExecBusy(false)
    }
  }

  const handleCreateDB = async (e: React.FormEvent) => {
    e.preventDefault()
    try {
      await api.createDBAsset(dbForm)
      setDBForm({ name: '', engine: 'mysql', host: '127.0.0.1', port: 3306, database_name: '', username: 'root', password: '', allow_viewer: false })
      flash(true, '数据库资产创建成功')
      loadDB()
    } catch (err) {
      flash(false, err instanceof Error ? err.message : '创建失败')
    }
  }

  const handleCreateK8s = async (e: React.FormEvent) => {
    e.preventDefault()
    try {
      await api.createK8sCluster(k8sForm)
      setK8sForm({ name: '', api_server: '', kubeconfig: '', default_namespace: 'default', allow_viewer: false })
      flash(true, 'K8s 集群已加密托管')
      loadK8s()
    } catch (err) {
      flash(false, err instanceof Error ? err.message : '纳管失败')
    }
  }

  const handleSelectCluster = async (id: number) => {
    setSelCluster(id)
    setPods([])
    try {
      const nsRes = await api.listK8sNamespaces(id)
      const list = nsRes.items || ['default']
      setNamespaces(list)
      const ns = list.includes('default') ? 'default' : list[0]
      setSelNs(ns)
      const podRes = await api.listK8sPods(id, ns)
      setPods(podRes.items || [])
    } catch (err) {
      flash(false, err instanceof Error ? err.message : '拉取 K8s Pod 列表失败')
    }
  }

  const handleOpenPodExec = async (pod: K8sPodSummary) => {
    try {
      const res = await api.createK8sTicket({
        cluster_id: selCluster,
        namespace: pod.namespace,
        pod: pod.name,
        container: pod.containers[0] || '',
        shell: '/bin/sh',
        cols: 110,
        rows: 32,
      })
      setK8sModal({ ticket: res.ticket, title: `${pod.namespace}/${pod.name}` })
    } catch (err) {
      flash(false, err instanceof Error ? err.message : '创建 Pod Exec 票据失败')
    }
  }

  const handleCreateDesktop = async (e: React.FormEvent) => {
    e.preventDefault()
    try {
      await api.createDesktopAsset(deskForm)
      setDeskForm({ name: '', protocol: 'rdp', host: '', port: 3389, username: 'Administrator', password: '', domain: '', guacd_addr: '', allow_viewer: false })
      flash(true, '图形桌面资产创建成功')
      loadDesktop()
    } catch (err) {
      flash(false, err instanceof Error ? err.message : '创建失败')
    }
  }

  const handleConnectDesktop = async (asset: DesktopAsset) => {
    try {
      const res = await api.createDesktopTicket(asset.id)
      setActiveDesktop({ asset, ticket: res.ticket, status: '正在建立协议隧道与录屏流...' })
      const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:'
      const ws = new WebSocket(`${proto}//${window.location.host}/api/v1/desktop/ws?ticket=${encodeURIComponent(res.ticket)}`)
      deskWsRef.current?.close()
      deskWsRef.current = ws
      ws.onopen = () => setActiveDesktop((cur) => (cur ? { ...cur, status: `已接入 ${asset.protocol.toUpperCase()} 代理（全程录屏流已激活）` } : null))
      ws.onmessage = (ev) => {
        if (typeof ev.data === 'string' && ev.data.includes('.error,')) {
          setActiveDesktop((cur) => (cur ? { ...cur, status: `代理错误: ${ev.data}` } : null))
        }
      }
      ws.onclose = () => {
        setActiveDesktop((cur) => (cur ? { ...cur, status: '会话已结束，录屏已归档' } : null))
        loadDesktop()
      }
    } catch (err) {
      flash(false, err instanceof Error ? err.message : '发起桌面连接失败')
    }
  }

  const handleRunBatch = async (e: React.FormEvent) => {
    e.preventDefault()
    if (batchSelIds.length === 0) {
      flash(false, '请至少勾选一台目标 SSH 主机')
      return
    }
    setRunningBatch(true)
    try {
      const res = await api.createBatchJob({
        name: batchName.trim() || undefined,
        job_type: batchType,
        content: batchContent,
        asset_ids: batchSelIds,
      })
      setBatchDetail({ job: res.job, results: res.results || [] })
      flash(true, `批量作业执行完成：成功 ${res.job.success_count} / 失败 ${res.job.failed_count}`)
      loadOps()
    } catch (err) {
      flash(false, err instanceof Error ? err.message : '批量执行失败')
      loadOps()
    } finally {
      setRunningBatch(false)
    }
  }

  const handleRotate = async (asset: SSHAsset, rotType: 'password' | 'ssh_key') => {
    if (!window.confirm(`确认对 ${asset.name} (${asset.username}@${asset.host}) 执行「${rotType === 'password' ? '强密码自动改密' : 'Ed25519 密钥轮换'}」？\n系统将在验证新凭证可登录后才覆写数据库。`)) return
    setRotatingId(asset.id)
    try {
      const res = await api.rotateSSHAsset(asset.id, rotType)
      flash(true, res.log.message)
      loadOps()
    } catch (err) {
      flash(false, err instanceof Error ? err.message : '轮换失败')
      loadOps()
    } finally {
      setRotatingId(null)
    }
  }

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-bold text-slate-900 flex items-center gap-2">
          <Layers className="h-5 w-5 text-indigo-600" />
          多协议审计中心与批量自动化运维
        </h1>
        <p className="text-xs text-slate-500 mt-0.5">
          统一纳管 MySQL / PostgreSQL / Redis SQL 防火墙审计、K8s 容器终端录像、Windows RDP (guacd) / VNC 录屏、多主机批量下发与原子凭证轮换
        </p>
      </div>

      {toast && (
        <div className={`px-4 py-2.5 rounded-xl text-xs border flex items-center justify-between ${toast.ok ? 'bg-emerald-50 border-emerald-200 text-emerald-800' : 'bg-rose-50 border-rose-200 text-rose-800'}`}>
          <span>{toast.text}</span>
          <button onClick={() => setToast(null)}><X className="h-4 w-4" /></button>
        </div>
      )}

      <div className="bg-white rounded-xl border border-slate-200 p-1.5 flex flex-wrap gap-1.5">
        {[
          { k: 'db' as TabKey, label: '数据库审计 (MySQL/PG/Redis)', icon: Database, admin: false },
          { k: 'k8s' as TabKey, label: 'K8s 容器终端', icon: Box, admin: false },
          { k: 'desktop' as TabKey, label: 'Windows RDP / VNC 桌面', icon: Monitor, admin: false },
          { k: 'batch' as TabKey, label: '多主机批量运维', icon: Terminal, admin: true },
          { k: 'rotate' as TabKey, label: '资产自动改密轮换', icon: KeyRound, admin: true },
        ]
          .filter((x) => !x.admin || isAdmin)
          .map(({ k, label, icon: Icon }) => (
            <button
              key={k}
              onClick={() => setTab(k)}
              className={`inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-semibold ${
                tab === k ? 'bg-indigo-600 text-white shadow-sm' : 'text-slate-600 hover:bg-slate-100'
              }`}
            >
              <Icon className="h-3.5 w-3.5" />
              {label}
            </button>
          ))}
      </div>

      {/* ==================== TAB 1: 数据库审计 ==================== */}
      {tab === 'db' && (
        <div className="space-y-4">
          {isAdmin && (
            <form onSubmit={handleCreateDB} className="bg-white rounded-xl border border-slate-200 p-4 space-y-3">
              <div className="text-xs font-semibold text-slate-800">新增数据库资产（AES-256-GCM 密文托管，内置高危 SQL/Redis 拦截）</div>
              <div className="grid grid-cols-2 md:grid-cols-4 gap-2.5 text-xs">
                <input required placeholder="名称，如 prod-mysql" value={dbForm.name} onChange={(e) => setDBForm({ ...dbForm, name: e.target.value })} className="px-2.5 py-1.5 rounded-lg border border-slate-300" />
                <select value={dbForm.engine} onChange={(e) => {
                  const eng = e.target.value
                  setDBForm({ ...dbForm, engine: eng, port: eng === 'mysql' ? 3306 : eng === 'postgres' ? 5432 : 6379 })
                }} className="px-2.5 py-1.5 rounded-lg border border-slate-300 bg-white">
                  <option value="mysql">MySQL</option>
                  <option value="postgres">PostgreSQL</option>
                  <option value="redis">Redis</option>
                </select>
                <input required placeholder="Host" value={dbForm.host} onChange={(e) => setDBForm({ ...dbForm, host: e.target.value })} className="px-2.5 py-1.5 rounded-lg border border-slate-300 font-mono" />
                <input type="number" placeholder="端口" value={dbForm.port} onChange={(e) => setDBForm({ ...dbForm, port: Number(e.target.value) })} className="px-2.5 py-1.5 rounded-lg border border-slate-300 font-mono" />
                <input placeholder="库名 / Redis DB序号" value={dbForm.database_name} onChange={(e) => setDBForm({ ...dbForm, database_name: e.target.value })} className="px-2.5 py-1.5 rounded-lg border border-slate-300 font-mono" />
                <input placeholder="用户名 (Redis 可空)" value={dbForm.username} onChange={(e) => setDBForm({ ...dbForm, username: e.target.value })} className="px-2.5 py-1.5 rounded-lg border border-slate-300 font-mono" />
                <input type="password" placeholder="密码" value={dbForm.password} onChange={(e) => setDBForm({ ...dbForm, password: e.target.value })} className="px-2.5 py-1.5 rounded-lg border border-slate-300" />
                <button type="submit" className="inline-flex items-center justify-center gap-1 px-3 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-semibold">
                  <Plus className="h-3.5 w-3.5" /> 添加数据库
                </button>
              </div>
            </form>
          )}

          <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
            <div className="bg-white rounded-xl border border-slate-200 p-4 space-y-2">
              <div className="text-xs font-semibold text-slate-800">数据库资产列表 ({dbAssets.length})</div>
              {dbAssets.length === 0 ? (
                <div className="text-xs text-slate-400 py-6 text-center">暂无数据库资产</div>
              ) : (
                dbAssets.map((a) => (
                  <div
                    key={a.id}
                    onClick={() => setSelDB(a.id)}
                    className={`p-2.5 rounded-lg border cursor-pointer flex items-center justify-between ${selDB === a.id ? 'bg-indigo-50 border-indigo-300' : 'border-slate-200 hover:bg-slate-50'}`}
                  >
                    <div className="min-w-0">
                      <div className="text-xs font-semibold text-slate-900 truncate">{a.name}</div>
                      <div className="text-[11px] font-mono text-slate-500">{a.engine}://{a.host}:{a.port}/{a.database_name}</div>
                    </div>
                    {isAdmin && (
                      <button onClick={(e) => { e.stopPropagation(); api.deleteDBAsset(a.id).then(loadDB) }} className="p-1 text-slate-400 hover:text-rose-600">
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    )}
                  </div>
                ))
              )}
            </div>

            <div className="lg:col-span-2 bg-white rounded-xl border border-slate-200 p-4 space-y-3">
              <form onSubmit={handleExecDB} className="space-y-2.5">
                <div className="text-xs font-semibold text-slate-800">在线 SQL / Redis 审计执行台（自动拦截 DROP / TRUNCATE / 无 WHERE 删改 / FLUSHALL）</div>
                <textarea
                  rows={3}
                  value={stmt}
                  onChange={(e) => setStmt(e.target.value)}
                  className="w-full px-3 py-2 rounded-lg border border-slate-300 font-mono text-xs bg-slate-950 text-emerald-300"
                  placeholder="输入 SQL 或 Redis 命令..."
                />
                <button disabled={!selDB || execBusy} type="submit" className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-semibold bg-indigo-600 hover:bg-indigo-700 text-white disabled:opacity-50">
                  <Play className="h-3.5 w-3.5" /> {execBusy ? '执行中...' : '审计执行'}
                </button>
              </form>

              {dbRes && (
                <div className="overflow-x-auto border border-slate-200 rounded-lg max-h-60">
                  <table className="w-full text-xs text-left font-mono">
                    <thead className="bg-slate-50 border-b border-slate-200">
                      <tr>{dbRes.columns.map((c, idx) => <th key={idx} className="px-3 py-1.5 font-semibold">{c}</th>)}</tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100">
                      {dbRes.rows.map((r, ri) => (
                        <tr key={ri}>{r.map((cell, ci) => <td key={ci} className="px-3 py-1 whitespace-nowrap">{cell}</td>)}</tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          </div>

          <div className="bg-white rounded-xl border border-slate-200 overflow-hidden">
            <div className="px-4 py-2.5 border-b border-slate-200 text-xs font-semibold text-slate-800">最近 SQL / Redis 审计与阻断流水</div>
            <div className="overflow-x-auto">
              <table className="w-full text-xs text-left">
                <thead className="bg-slate-50 text-[11px] text-slate-500 border-b border-slate-200">
                  <tr>
                    <th className="px-4 py-2">时间</th>
                    <th className="px-4 py-2">操作人 / 目标</th>
                    <th className="px-4 py-2">语句</th>
                    <th className="px-4 py-2">状态 / 规则</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {dbLogs.map((l) => (
                    <tr key={l.id}>
                      <td className="px-4 py-2 whitespace-nowrap text-slate-500">{formatDateTime(l.executed_at)}</td>
                      <td className="px-4 py-2 whitespace-nowrap font-mono">{l.web_username} → {l.asset_name} ({l.engine})</td>
                      <td className="px-4 py-2 font-mono break-all">{l.statement}</td>
                      <td className="px-4 py-2 whitespace-nowrap">
                        <span className={`px-2 py-0.5 rounded text-[10px] font-semibold ${l.status === 'blocked' ? 'bg-rose-600 text-white' : l.status === 'success' ? 'bg-emerald-50 text-emerald-700' : 'bg-amber-50 text-amber-700'}`}>
                          {l.status === 'blocked' ? `已阻断 ${l.matched_rule}` : l.status}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* ==================== TAB 2: K8s 容器终端 ==================== */}
      {tab === 'k8s' && (
        <div className="space-y-4">
          {isAdmin && (
            <form onSubmit={handleCreateK8s} className="bg-white rounded-xl border border-slate-200 p-4 space-y-3">
              <div className="text-xs font-semibold text-slate-800">纳管 Kubernetes 集群（kubeconfig 加密落库，Pod Exec 自动录制 .cast.gz 与高危命令拦截）</div>
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5 text-xs">
                <input required placeholder="集群名称，如 prod-k8s" value={k8sForm.name} onChange={(e) => setK8sForm({ ...k8sForm, name: e.target.value })} className="px-3 py-1.5 rounded-lg border border-slate-300" />
                <input placeholder="默认 Namespace (默认 default)" value={k8sForm.default_namespace} onChange={(e) => setK8sForm({ ...k8sForm, default_namespace: e.target.value })} className="px-3 py-1.5 rounded-lg border border-slate-300 font-mono" />
                <input placeholder="API Server 覆盖（可选）" value={k8sForm.api_server} onChange={(e) => setK8sForm({ ...k8sForm, api_server: e.target.value })} className="px-3 py-1.5 rounded-lg border border-slate-300 font-mono" />
              </div>
              <textarea required rows={3} placeholder="粘贴 kubeconfig YAML..." value={k8sForm.kubeconfig} onChange={(e) => setK8sForm({ ...k8sForm, kubeconfig: e.target.value })} className="w-full px-3 py-2 rounded-lg border border-slate-300 font-mono text-xs" />
              <button type="submit" className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-semibold bg-indigo-600 hover:bg-indigo-700 text-white">
                <Plus className="h-3.5 w-3.5" /> 纳管集群
              </button>
            </form>
          )}

          <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
            <div className="bg-white rounded-xl border border-slate-200 p-4 space-y-2">
              <div className="text-xs font-semibold text-slate-800">已托管集群 ({clusters.length})</div>
              {clusters.map((c) => (
                <div key={c.id} onClick={() => handleSelectCluster(c.id)} className={`p-2.5 rounded-lg border cursor-pointer flex items-center justify-between ${selCluster === c.id ? 'bg-indigo-50 border-indigo-300' : 'border-slate-200 hover:bg-slate-50'}`}>
                  <div className="min-w-0">
                    <div className="text-xs font-semibold truncate">{c.name}</div>
                    <div className="text-[11px] font-mono text-slate-500 truncate">{c.api_server}</div>
                  </div>
                  {isAdmin && (
                    <button onClick={(e) => { e.stopPropagation(); api.deleteK8sCluster(c.id).then(loadK8s) }} className="p-1 text-slate-400 hover:text-rose-600">
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  )}
                </div>
              ))}
            </div>
            <div className="lg:col-span-2 bg-white rounded-xl border border-slate-200 p-4 space-y-3">
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold text-slate-800">Pod 容器列表</span>
                {namespaces.length > 0 && (
                  <select value={selNs} onChange={(e) => { setSelNs(e.target.value); api.listK8sPods(selCluster, e.target.value).then((r) => setPods(r.items || [])) }} className="px-2.5 py-1 rounded border border-slate-300 text-xs font-mono">
                    {namespaces.map((n) => <option key={n} value={n}>{n}</option>)}
                  </select>
                )}
              </div>
              {pods.length === 0 ? (
                <div className="py-8 text-center text-xs text-slate-400">选择左侧集群拉取 Namespace 与 Pod 列表</div>
              ) : (
                <div className="space-y-2">
                  {pods.map((pod) => (
                    <div key={pod.name} className="p-3 rounded-lg border border-slate-200 flex items-center justify-between">
                      <div>
                        <div className="text-xs font-mono font-semibold text-slate-900">{pod.name}</div>
                        <div className="text-[11px] text-slate-500">{pod.phase} · {pod.pod_ip} · 容器: {pod.containers.join(', ')}</div>
                      </div>
                      <button onClick={() => handleOpenPodExec(pod)} className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg text-xs font-semibold bg-indigo-600 hover:bg-indigo-700 text-white">
                        <Terminal className="h-3.5 w-3.5" /> 进入容器终端
                      </button>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* ==================== TAB 3: Windows RDP (guacd 方案 A) / VNC ==================== */}
      {tab === 'desktop' && (
        <div className="space-y-4">
          <div className="bg-slate-900 text-slate-200 rounded-xl px-4 py-3 text-xs flex flex-wrap items-center justify-between gap-2">
            <span>
              <strong>Windows RDP 方案 A (guacd)</strong> 默认地址：<code className="text-emerald-300 font-mono">{defaultGuacd}</code>（按需执行 <code className="text-amber-300 font-mono">docker compose -f deploy/guacd-docker-compose.yml up -d</code> 启用）；Linux VNC 零依赖内置直连。
            </span>
          </div>

          {isAdmin && (
            <form onSubmit={handleCreateDesktop} className="bg-white rounded-xl border border-slate-200 p-4 space-y-3">
              <div className="text-xs font-semibold text-slate-800">新增图形桌面资产（RDP / VNC）</div>
              <div className="grid grid-cols-2 md:grid-cols-4 gap-2.5 text-xs">
                <input required placeholder="名称，如 win-bastion-01" value={deskForm.name} onChange={(e) => setDeskForm({ ...deskForm, name: e.target.value })} className="px-2.5 py-1.5 rounded-lg border border-slate-300" />
                <select value={deskForm.protocol} onChange={(e) => { const p = e.target.value; setDeskForm({ ...deskForm, protocol: p, port: p === 'rdp' ? 3389 : 5900 }) }} className="px-2.5 py-1.5 rounded-lg border border-slate-300 bg-white">
                  <option value="rdp">Windows RDP (via guacd)</option>
                  <option value="vnc">Linux VNC (纯 Go 内置)</option>
                </select>
                <input required placeholder="目标主机 IP" value={deskForm.host} onChange={(e) => setDeskForm({ ...deskForm, host: e.target.value })} className="px-2.5 py-1.5 rounded-lg border border-slate-300 font-mono" />
                <input type="number" value={deskForm.port} onChange={(e) => setDeskForm({ ...deskForm, port: Number(e.target.value) })} className="px-2.5 py-1.5 rounded-lg border border-slate-300 font-mono" />
                <input placeholder="登录账号" value={deskForm.username} onChange={(e) => setDeskForm({ ...deskForm, username: e.target.value })} className="px-2.5 py-1.5 rounded-lg border border-slate-300 font-mono" />
                <input type="password" placeholder="密码" value={deskForm.password} onChange={(e) => setDeskForm({ ...deskForm, password: e.target.value })} className="px-2.5 py-1.5 rounded-lg border border-slate-300" />
                <input placeholder="AD 域（可选）" value={deskForm.domain} onChange={(e) => setDeskForm({ ...deskForm, domain: e.target.value })} className="px-2.5 py-1.5 rounded-lg border border-slate-300" />
                <button type="submit" className="inline-flex items-center justify-center gap-1 px-3 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-semibold">
                  <Plus className="h-3.5 w-3.5" /> 添加桌面资产
                </button>
              </div>
            </form>
          )}

          {activeDesktop && (
            <div className="bg-slate-950 text-slate-100 rounded-xl border border-slate-800 p-4 flex items-center justify-between">
              <div className="text-xs">
                <span className="font-semibold text-indigo-300">{activeDesktop.asset.name} ({activeDesktop.asset.protocol.toUpperCase()})</span>
                <span className="ml-3 text-slate-300">{activeDesktop.status}</span>
              </div>
              <button onClick={() => { deskWsRef.current?.close(); setActiveDesktop(null) }} className="px-3 py-1 rounded bg-rose-600 text-xs text-white">断开桌面</button>
            </div>
          )}

          <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
            {desktopAssets.map((a) => (
              <div key={a.id} className="bg-white rounded-xl border border-slate-200 p-4 flex flex-col justify-between gap-3">
                <div>
                  <div className="flex items-center justify-between">
                    <span className="text-sm font-semibold text-slate-900">{a.name}</span>
                    <span className="px-2 py-0.5 rounded bg-indigo-50 text-indigo-700 text-[10px] font-bold uppercase">{a.protocol}</span>
                  </div>
                  <div className="text-xs font-mono text-slate-500 mt-1">{a.username ? `${a.username}@` : ''}{a.host}:{a.port}</div>
                </div>
                <div className="flex items-center gap-2">
                  <button onClick={() => handleConnectDesktop(a)} className="flex-1 inline-flex items-center justify-center gap-1 px-3 py-1.5 rounded-lg text-xs font-semibold bg-indigo-600 hover:bg-indigo-700 text-white">
                    <Monitor className="h-3.5 w-3.5" /> 启动桌面录屏会话
                  </button>
                  {isAdmin && (
                    <button onClick={() => api.deleteDesktopAsset(a.id).then(loadDesktop)} className="p-1.5 rounded border border-slate-200 text-slate-400 hover:text-rose-600">
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  )}
                </div>
              </div>
            ))}
          </div>

          <div className="bg-white rounded-xl border border-slate-200 overflow-hidden">
            <div className="px-4 py-2.5 border-b border-slate-200 text-xs font-semibold text-slate-800">图形桌面录屏归档记录 (.guac.gz / .rfb.gz)</div>
            <table className="w-full text-xs text-left">
              <thead className="bg-slate-50 text-[11px] text-slate-500 border-b border-slate-200">
                <tr>
                  <th className="px-4 py-2">时间</th>
                  <th className="px-4 py-2">操作人 / 目标</th>
                  <th className="px-4 py-2">协议 / 状态</th>
                  <th className="px-4 py-2">录屏大小 / 时长</th>
                  <th className="px-4 py-2 text-right">归档下载</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {desktopSessions.map((s) => (
                  <tr key={s.id}>
                    <td className="px-4 py-2 text-slate-500">{formatDateTime(s.started_at)}</td>
                    <td className="px-4 py-2 font-mono">{s.web_username} → {s.asset_name} ({s.host}:{s.port})</td>
                    <td className="px-4 py-2 uppercase">{s.protocol} · {s.status}</td>
                    <td className="px-4 py-2">{formatBytes(s.recording_size)} · {formatDuration(s.duration_sec)}</td>
                    <td className="px-4 py-2 text-right">
                      {s.recording_size > 0 && (
                        <button onClick={() => api.downloadDesktopRecording(s.id, `${s.session_uid}.${s.protocol === 'vnc' ? 'rfb' : 'guac'}.gz`)} className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-slate-100 hover:bg-slate-200 text-slate-700">
                          <Download className="h-3 w-3" /> 下载录屏
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* ==================== TAB 4: 多主机批量运维 ==================== */}
      {tab === 'batch' && isAdmin && (
        <div className="space-y-4">
          <form onSubmit={handleRunBatch} className="bg-white rounded-xl border border-slate-200 p-4 space-y-3">
            <div className="text-xs font-semibold text-slate-800">多主机批量命令/脚本下发（复用 Agent 反向隧道 + rules.yaml 下发前高危熔断检查）</div>
            <div className="flex flex-wrap gap-2">
              {sshAssets.map((a) => {
                const checked = batchSelIds.includes(a.id)
                return (
                  <label key={a.id} className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg border text-xs cursor-pointer ${checked ? 'bg-indigo-50 border-indigo-300 text-indigo-800 font-semibold' : 'bg-slate-50 border-slate-200 text-slate-600'}`}>
                    <input type="checkbox" checked={checked} onChange={() => setBatchSelIds((p) => (p.includes(a.id) ? p.filter((x) => x !== a.id) : [...p, a.id]))} className="rounded" />
                    #{a.id} {a.name} ({a.host})
                  </label>
                )
              })}
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5 text-xs">
              <input placeholder="作业名称（可选）" value={batchName} onChange={(e) => setBatchName(e.target.value)} className="sm:col-span-2 px-3 py-1.5 rounded-lg border border-slate-300" />
              <select value={batchType} onChange={(e) => setBatchType(e.target.value as 'command' | 'script')} className="px-3 py-1.5 rounded-lg border border-slate-300 bg-white">
                <option value="command">单行命令</option>
                <option value="script">多行 Shell 脚本</option>
              </select>
            </div>
            <textarea required rows={3} value={batchContent} onChange={(e) => setBatchContent(e.target.value)} className="w-full px-3 py-2 rounded-lg border border-slate-300 font-mono text-xs bg-slate-950 text-emerald-300" />
            <button disabled={runningBatch} type="submit" className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg text-xs font-semibold bg-indigo-600 hover:bg-indigo-700 text-white disabled:opacity-50">
              <Play className="h-3.5 w-3.5" /> {runningBatch ? '并发执行中...' : '开始批量下发'}
            </button>
          </form>

          {batchDetail && (
            <div className="bg-white rounded-xl border border-slate-200 p-4 space-y-2.5">
              <div className="text-xs font-semibold text-slate-800">作业明细：{batchDetail.job.name}（成功 {batchDetail.job.success_count} / 失败 {batchDetail.job.failed_count}）</div>
              {batchDetail.results.map((r) => (
                <div key={r.id} className="p-3 rounded-lg bg-slate-950 text-slate-200 font-mono text-xs space-y-1">
                  <div className="flex items-center justify-between">
                    <span className="font-semibold text-indigo-300">{r.asset_name} ({r.host})</span>
                    <span className={r.status === 'success' ? 'text-emerald-400' : 'text-rose-400'}>exit={r.exit_code} · {r.duration_ms}ms</span>
                  </div>
                  {r.stdout && <pre className="whitespace-pre-wrap text-emerald-200">{r.stdout}</pre>}
                  {r.stderr && <pre className="whitespace-pre-wrap text-rose-300">{r.stderr}</pre>}
                </div>
              ))}
            </div>
          )}

          <div className="bg-white rounded-xl border border-slate-200 overflow-hidden">
            <div className="px-4 py-2.5 border-b border-slate-200 text-xs font-semibold text-slate-800">历史批量作业</div>
            <table className="w-full text-xs text-left">
              <thead className="bg-slate-50 text-[11px] text-slate-500 border-b border-slate-200">
                <tr>
                  <th className="px-4 py-2">时间</th>
                  <th className="px-4 py-2">作业名 / 命令</th>
                  <th className="px-4 py-2">结果统计</th>
                  <th className="px-4 py-2 text-right">详情</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {batchJobs.map((j) => (
                  <tr key={j.id}>
                    <td className="px-4 py-2 text-slate-500 whitespace-nowrap">{formatDateTime(j.started_at)}</td>
                    <td className="px-4 py-2">
                      <div className="font-semibold">{j.name}</div>
                      <code className="text-[11px] text-slate-500">{j.content.slice(0, 80)}</code>
                    </td>
                    <td className="px-4 py-2 whitespace-nowrap">
                      {j.status === 'blocked' ? (
                        <span className="px-2 py-0.5 rounded bg-rose-600 text-white text-[10px] font-semibold">安全熔断拦截</span>
                      ) : (
                        <span>成功 {j.success_count} / 失败 {j.failed_count} (共 {j.total_targets})</span>
                      )}
                    </td>
                    <td className="px-4 py-2 text-right">
                      <button onClick={() => api.getBatchJob(j.id).then(setBatchDetail)} className="text-indigo-600 hover:underline">查看输出</button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* ==================== TAB 5: 资产自动改密与密钥轮换 ==================== */}
      {tab === 'rotate' && isAdmin && (
        <div className="space-y-4">
          <div className="bg-white rounded-xl border border-slate-200 overflow-hidden">
            <div className="px-4 py-3 border-b border-slate-200 flex items-center justify-between">
              <span className="text-xs font-semibold text-slate-800">托管 SSH 资产一键原子轮换（远端更新 → 独立二次连接验证通过 → 原子更新密文库）</span>
              <button onClick={loadOps} className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-slate-100 text-xs text-slate-700"><RefreshCw className="h-3 w-3" />刷新</button>
            </div>
            <table className="w-full text-xs text-left">
              <thead className="bg-slate-50 text-[11px] text-slate-500 border-b border-slate-200">
                <tr>
                  <th className="px-4 py-2">资产</th>
                  <th className="px-4 py-2">连接地址</th>
                  <th className="px-4 py-2">当前认证方式</th>
                  <th className="px-4 py-2 text-right">原子轮换操作</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {sshAssets.map((a) => (
                  <tr key={a.id}>
                    <td className="px-4 py-2.5 font-semibold">{a.name}</td>
                    <td className="px-4 py-2.5 font-mono text-indigo-700">{a.username}@{a.host}:{a.port}</td>
                    <td className="px-4 py-2.5">{a.auth_type}</td>
                    <td className="px-4 py-2.5 text-right space-x-2">
                      <button disabled={rotatingId === a.id || !a.has_secret} onClick={() => handleRotate(a, 'password')} className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-indigo-50 hover:bg-indigo-100 text-indigo-700 border border-indigo-200 disabled:opacity-40">
                        <RotateCw className={`h-3 w-3 ${rotatingId === a.id ? 'animate-spin' : ''}`} /> 轮换 20 位强密码
                      </button>
                      <button disabled={rotatingId === a.id || !a.has_secret} onClick={() => handleRotate(a, 'ssh_key')} className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-emerald-50 hover:bg-emerald-100 text-emerald-700 border border-emerald-200 disabled:opacity-40">
                        <KeyRound className="h-3 w-3" /> 轮换 Ed25519 私钥
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="bg-white rounded-xl border border-slate-200 overflow-hidden">
            <div className="px-4 py-2.5 border-b border-slate-200 text-xs font-semibold text-slate-800">凭证轮换审计历史</div>
            <table className="w-full text-xs text-left">
              <thead className="bg-slate-50 text-[11px] text-slate-500 border-b border-slate-200">
                <tr>
                  <th className="px-4 py-2">时间</th>
                  <th className="px-4 py-2">资产 / 账号</th>
                  <th className="px-4 py-2">轮换类型</th>
                  <th className="px-4 py-2">状态与详情</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {rotLogs.map((l) => (
                  <tr key={l.id}>
                    <td className="px-4 py-2 text-slate-500 whitespace-nowrap">{formatDateTime(l.executed_at)}</td>
                    <td className="px-4 py-2 font-mono">{l.asset_name} ({l.remote_user}@{l.host})</td>
                    <td className="px-4 py-2">{l.rotation_type}</td>
                    <td className="px-4 py-2">
                      <span className={`px-1.5 py-0.5 rounded text-[10px] font-semibold mr-2 ${l.status === 'success' ? 'bg-emerald-50 text-emerald-700' : 'bg-rose-50 text-rose-700'}`}>{l.status}</span>
                      <span className="text-slate-600">{l.message}</span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* K8s Pod Exec 终端弹窗 */}
      {k8sModal && (
        <div className="fixed inset-0 z-50 bg-slate-950/80 flex items-center justify-center p-4">
          <div className="bg-slate-950 rounded-xl border border-slate-700 w-full max-w-5xl h-[75vh] flex flex-col overflow-hidden">
            <div className="px-4 py-2.5 border-b border-slate-800 flex items-center justify-between text-xs text-slate-200">
              <span className="font-mono font-semibold">K8s Pod Exec 审计终端：{k8sModal.title}（全程 .cast.gz 录像已开启）</span>
              <button onClick={() => setK8sModal(null)} className="text-slate-400 hover:text-white"><X className="h-4 w-4" /></button>
            </div>
            <div ref={k8sTermHostRef} className="flex-1 p-2" />
          </div>
        </div>
      )}
    </div>
  )
}
