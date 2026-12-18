import React, { useCallback, useEffect, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import {
  Activity,
  CheckCircle2,
  Download,
  Lock,
  Network,
  Play,
  Plus,
  QrCode,
  RefreshCw,
  Shield,
  Sliders,
  Trash2,
  X,
} from 'lucide-react'
import { api } from '../api'
import { useAuth } from '../context/AuthContext'
import { SSHAsciinemaModal } from '../components/SSHAsciinemaModal'
import type { WGACLRule, WGFlowLog, WGPeer, WGServerConfig } from '../types'
import { formatBytes, formatDateTime } from '../utils/format'

type WGTab = 'peers' | 'flows' | 'acl' | 'config'

export function WireGuardPage() {
  const { isAdmin } = useAuth()
  const navigate = useNavigate()
  const [tab, setTab] = useState<WGTab>('peers')
  const [toast, setToast] = useState<{ ok: boolean; text: string } | null>(null)

  const [cfg, setCfg] = useState<WGServerConfig | null>(null)
  const [summary, setSummary] = useState({ total_peers: 0, online_peers: 0, acl_count: 0 })
  const [peers, setPeers] = useState<WGPeer[]>([])
  const [flows, setFlows] = useState<WGFlowLog[]>([])
  const [aclRules, setACLRules] = useState<WGACLRule[]>([])

  // 签发设备弹窗/结果
  const [devName, setDevName] = useState('')
  const [devExp, setDevExp] = useState('')
  const [issued, setIssued] = useState<{ peer: WGPeer; client_conf: string; qr_data_url: string } | null>(null)

  // ACL 表单 & 实时仿真
  const [aclForm, setACLForm] = useState({
    name: '',
    priority: 100,
    subject_type: 'all',
    subject_val: '',
    dst_cidr: '10.0.0.0/24',
    protocol: 'tcp',
    port_range: '22',
    action: 'ALLOW',
  })
  const [simForm, setSimForm] = useState({ vpn_ip: '', dst_ip: '10.0.0.10', dst_port: 22, protocol: 'tcp' })
  const [simResult, setSimResult] = useState<{ action: string; matched_rule: string; peer: string } | null>(null)

  // 导出内核脚本
  const [exported, setExported] = useState<{
    wg_conf: string
    nft_rules: string
    pf_rules: string
    server_os: string
    firewall_backend: string
  } | null>(null)
  const [fwPreviewTab, setFwPreviewTab] = useState<'pf' | 'nft'>('pf')
  // 关联 SSH 录像回放弹窗
  const [playSSHSessId, setPlaySSHSessId] = useState<number | null>(null)

  const flash = useCallback((ok: boolean, text: string) => {
    setToast({ ok, text })
    window.setTimeout(() => setToast((cur) => (cur?.text === text ? null : cur)), 4500)
  }, [])

  const loadAll = useCallback(async () => {
    try {
      const [st, pRes, fRes] = await Promise.all([
        api.getWGStatus(),
        api.listWGPeers(),
        api.listWGFlows({ page_size: 50 }),
      ])
      setCfg(st.config)
      setSummary({ total_peers: st.total_peers, online_peers: st.online_peers, acl_count: st.acl_count })
      setPeers(pRes.items || [])
      setFlows(fRes.items || [])
      if (isAdmin) {
        const aRes = await api.listWGACLRules()
        setACLRules(aRes.items || [])
      }
    } catch {
      // ignore
    }
  }, [isAdmin])

  useEffect(() => {
    loadAll()
  }, [loadAll])

  const handleCreatePeer = async (e: React.FormEvent) => {
    e.preventDefault()
    try {
      const res = await api.createWGPeer({ device_name: devName.trim(), expires_at: devExp || undefined })
      setIssued(res)
      setDevName('')
      setDevExp('')
      flash(true, `已签发 WireGuard 客户端配置（固定内网 IP: ${res.peer.vpn_ip}/32），私钥仅展示这一次！`)
      loadAll()
    } catch (err) {
      flash(false, err instanceof Error ? err.message : '签发失败')
    }
  }

  const downloadClientConf = (conf: string, fileName: string) => {
    const blob = new Blob([conf], { type: 'text/plain;charset=utf-8' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = fileName
    a.click()
    URL.revokeObjectURL(url)
  }

  const handleSaveConfig = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!cfg) return
    try {
      const res = await api.updateWGConfig(cfg as unknown as Record<string, unknown>)
      setCfg(res.config)
      flash(true, res.message || 'WireGuard 服务端配置已保存')
      loadAll()
    } catch (err) {
      flash(false, err instanceof Error ? err.message : '保存失败')
    }
  }

  const handleSyncKernel = async () => {
    try {
      const res = await api.syncWGKernel()
      flash(res.kernel_synced, res.message)
      loadAll()
    } catch (err) {
      flash(false, err instanceof Error ? err.message : '同步失败')
    }
  }

  const handleCreateACL = async (e: React.FormEvent) => {
    e.preventDefault()
    try {
      await api.createWGACLRule(aclForm)
      setACLForm({ ...aclForm, name: '' })
      flash(true, 'WireGuard 零信任 ACL 规则已生效')
      loadAll()
    } catch (err) {
      flash(false, err instanceof Error ? err.message : '添加 ACL 失败')
    }
  }

  const handleSimulateACL = async (e: React.FormEvent) => {
    e.preventDefault()
    try {
      const res = await api.checkWGACL(simForm)
      setSimResult(res)
    } catch (err) {
      flash(false, err instanceof Error ? err.message : '仿真失败')
    }
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold text-slate-900 flex items-center gap-2">
            <Network className="h-5 w-5 text-indigo-600" />
            WireGuard 零信任 VPN 审计与录像归因
          </h1>
          <p className="text-xs text-slate-500 mt-0.5">
            Linux 内核态 wg0 + nftables 零信任隔离（方案 A）+ Curve25519 密钥/离线二维码签发 + L3/L4 访问流审计与堡垒机/eBPF 录像一键联动回放
          </p>
        </div>
        <button onClick={loadAll} className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs font-medium bg-white border border-slate-200 hover:bg-slate-50 text-slate-700">
          <RefreshCw className="h-3.5 w-3.5" /> 刷新状态
        </button>
      </div>

      {toast && (
        <div className={`px-4 py-2.5 rounded-xl text-xs border flex items-center justify-between ${toast.ok ? 'bg-emerald-50 border-emerald-200 text-emerald-800' : 'bg-rose-50 border-rose-200 text-rose-800'}`}>
          <span>{toast.text}</span>
          <button onClick={() => setToast(null)}><X className="h-4 w-4" /></button>
        </div>
      )}

      {/* 状态总览卡 */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
        <div className="bg-white rounded-xl border border-slate-200 px-4 py-3">
          <div className="text-xs text-slate-500">网关状态 ({cfg?.interface_name || 'wg0'})</div>
          <div className={`text-base font-bold mt-1 ${cfg?.enabled ? 'text-emerald-600' : 'text-slate-500'}`}>
            {cfg?.enabled ? `已启用 (UDP :${cfg.listen_port})` : '待启用'}
          </div>
        </div>
        <div className="bg-white rounded-xl border border-slate-200 px-4 py-3">
          <div className="text-xs text-slate-500">VPN 子网 / 堡垒机入口</div>
          <div className="text-sm font-mono font-bold text-indigo-700 mt-1">{cfg?.subnet_cidr || '10.88.0.0/24'}</div>
        </div>
        <div className="bg-white rounded-xl border border-slate-200 px-4 py-3">
          <div className="text-xs text-slate-500">在线设备 / 已签发设备</div>
          <div className="text-base font-bold text-slate-900 mt-1">
            <span className="text-emerald-600">{summary.online_peers}</span> / {summary.total_peers}
          </div>
        </div>
        <div className="bg-white rounded-xl border border-slate-200 px-4 py-3">
          <div className="text-xs text-slate-500">零信任隔离模式</div>
          <div className="text-sm font-bold text-slate-900 mt-1">
            {cfg?.enforce_bastion_only ? '默认仅放行堡垒机 (Strict)' : '自定义 ACL 放行'} · {summary.acl_count} 条规则
          </div>
        </div>
      </div>

      {/* 子标签 */}
      <div className="bg-white rounded-xl border border-slate-200 p-1.5 flex flex-wrap gap-1.5">
        {[
          { k: 'peers' as WGTab, label: '客户端设备与扫码接入', icon: QrCode, admin: false },
          { k: 'flows' as WGTab, label: 'VPN 访问流审计与录像归因', icon: Activity, admin: false },
          { k: 'acl' as WGTab, label: '零信任 ACL 防火墙策略', icon: Lock, admin: true },
          { k: 'config' as WGTab, label: '内核 wg0 / nftables 配置', icon: Sliders, admin: true },
        ]
          .filter((x) => !x.admin || isAdmin)
          .map(({ k, label, icon: Icon }) => (
            <button
              key={k}
              onClick={() => setTab(k)}
              className={`inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-semibold ${
                tab === k ? 'bg-indigo-600 text-white' : 'text-slate-600 hover:bg-slate-100'
              }`}
            >
              <Icon className="h-3.5 w-3.5" />
              {label}
            </button>
          ))}
      </div>

      {/* ==================== TAB 1: 客户端设备与扫码接入 ==================== */}
      {tab === 'peers' && (
        <div className="space-y-4">
          <form onSubmit={handleCreatePeer} className="bg-white rounded-xl border border-slate-200 p-4 flex flex-wrap items-end gap-3">
            <div className="flex-1 min-w-[200px]">
              <label className="block text-xs font-medium text-slate-700 mb-1">签发新 WireGuard 客户端设备</label>
              <input required value={devName} onChange={(e) => setDevName(e.target.value)} placeholder="如：MacBook-Pro / iPhone-Ops" className="w-full px-3 py-2 rounded-lg border border-slate-300 text-xs" />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">到期时间（可选）</label>
              <input type="datetime-local" value={devExp} onChange={(e) => setDevExp(e.target.value)} className="px-3 py-2 rounded-lg border border-slate-300 text-xs" />
            </div>
            <button type="submit" className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg text-xs font-semibold bg-indigo-600 hover:bg-indigo-700 text-white">
              <Plus className="h-3.5 w-3.5" /> 签发配置与二维码
            </button>
          </form>

          {issued && (
            <div className="bg-indigo-50/60 border border-indigo-200 rounded-xl p-4 flex flex-col md:flex-row gap-5 items-start">
              <img src={issued.qr_data_url} alt="WireGuard QR" className="w-44 h-44 rounded-lg bg-white p-2 border border-slate-200 shrink-0" />
              <div className="flex-1 min-w-0 space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-bold text-indigo-900">
                    一次性客户端配置文件（服务端不留存私钥，关闭后不可再次查看）
                  </span>
                  <div className="flex items-center gap-2">
                    <button onClick={() => downloadClientConf(issued.client_conf, `wg-${issued.peer.username}-${issued.peer.device_name}.conf`)} className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-indigo-600 text-white text-xs font-semibold">
                      <Download className="h-3.5 w-3.5" /> 下载 .conf
                    </button>
                    <button onClick={() => setIssued(null)} className="text-slate-400 hover:text-slate-600"><X className="h-4 w-4" /></button>
                  </div>
                </div>
                <pre className="p-3 rounded-lg bg-slate-950 text-emerald-300 font-mono text-[11px] overflow-x-auto">{issued.client_conf}</pre>
              </div>
            </div>
          )}

          <div className="bg-white rounded-xl border border-slate-200 overflow-hidden">
            <table className="w-full text-xs text-left">
              <thead className="bg-slate-50 text-[11px] text-slate-500 border-b border-slate-200">
                <tr>
                  <th className="px-4 py-3">归属账号 / 设备</th>
                  <th className="px-4 py-3">固定 VPN IP</th>
                  <th className="px-4 py-3">公钥 / 来源公网</th>
                  <th className="px-4 py-3">流量 (收 / 发)</th>
                  <th className="px-4 py-3">状态</th>
                  <th className="px-4 py-3 text-right">管控</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {peers.length === 0 ? (
                  <tr><td colSpan={6} className="py-8 text-center text-slate-400">暂无已签发的 WireGuard 设备</td></tr>
                ) : (
                  peers.map((p) => (
                    <tr key={p.id}>
                      <td className="px-4 py-3">
                        <div className="font-semibold text-slate-900">{p.username} · {p.device_name}</div>
                        <div className="text-[11px] text-slate-400">{p.expires_at ? `截止 ${formatDateTime(p.expires_at)}` : '长期有效'}</div>
                      </td>
                      <td className="px-4 py-3 font-mono font-semibold text-indigo-700">{p.vpn_ip}/32</td>
                      <td className="px-4 py-3 font-mono text-[11px]">
                        <div className="truncate max-w-[180px]" title={p.public_key}>{p.public_key}</div>
                        <div className="text-slate-400">{p.last_endpoint || '尚未握手'}</div>
                      </td>
                      <td className="px-4 py-3 font-mono text-slate-600">{formatBytes(p.rx_bytes)} / {formatBytes(p.tx_bytes)}</td>
                      <td className="px-4 py-3">
                        <span className={`px-2 py-0.5 rounded-full text-[11px] font-semibold ${!p.enabled ? 'bg-rose-50 text-rose-700' : p.online ? 'bg-emerald-50 text-emerald-700' : 'bg-slate-100 text-slate-600'}`}>
                          {!p.enabled ? '已停用' : p.online ? '在线' : '离线'}
                        </span>
                      </td>
                      <td className="px-4 py-3 text-right space-x-2">
                        {isAdmin && (
                          <button onClick={() => api.toggleWGPeer(p.id, !p.enabled).then(loadAll)} className="px-2 py-1 rounded border border-slate-200 hover:bg-slate-100 text-slate-700">
                            {p.enabled ? '停用' : '启用'}
                          </button>
                        )}
                        <button onClick={() => { if (window.confirm('确认吊销并删除该 VPN 设备？')) api.deleteWGPeer(p.id).then(loadAll) }} className="p-1.5 rounded text-slate-400 hover:text-rose-600 hover:bg-rose-50">
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* ==================== TAB 2: VPN 流审计与录像归因 ==================== */}
      {tab === 'flows' && (
        <div className="bg-white rounded-xl border border-slate-200 overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-200 text-xs font-semibold text-slate-800">
            WireGuard L3/L4 访问流审计（自动反查关联的 WebSSH / `:2222` 网关 / 目标机 eBPF TTY / RDP 录屏会话）
          </div>
          <table className="w-full text-xs text-left">
            <thead className="bg-slate-50 text-[11px] text-slate-500 border-b border-slate-200">
              <tr>
                <th className="px-4 py-2.5">时间</th>
                <th className="px-4 py-2.5">VPN 用户 / 源虚拟 IP</th>
                <th className="px-4 py-2.5">目标内网地址 : 端口</th>
                <th className="px-4 py-2.5">策略判决</th>
                <th className="px-4 py-2.5 text-right">关联操作录像</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {flows.length === 0 ? (
                <tr><td colSpan={5} className="py-10 text-center text-slate-400">暂无 WireGuard 流审计记录</td></tr>
              ) : (
                flows.map((f) => (
                  <tr key={f.id}>
                    <td className="px-4 py-2.5 text-slate-500 whitespace-nowrap">{formatDateTime(f.occurred_at)}</td>
                    <td className="px-4 py-2.5">
                      <div className="font-semibold text-slate-900">{f.username || 'unknown'} ({f.device_name || '-'})</div>
                      <div className="font-mono text-[11px] text-indigo-700">{f.vpn_ip}</div>
                    </td>
                    <td className="px-4 py-2.5 font-mono">{f.protocol.toUpperCase()} {f.dst_ip}:{f.dst_port}</td>
                    <td className="px-4 py-2.5">
                      <span className={`px-2 py-0.5 rounded text-[10px] font-semibold ${f.action === 'BLOCK' ? 'bg-rose-600 text-white' : 'bg-emerald-50 text-emerald-700'}`}>
                        {f.action} · {f.matched_rule}
                      </span>
                    </td>
                    <td className="px-4 py-2.5 text-right">
                      {f.linked_session_id ? (
                        f.linked_session_type === 'ssh' ? (
                          <button onClick={() => setPlaySSHSessId(f.linked_session_id)} className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-indigo-50 hover:bg-indigo-100 text-indigo-700 font-semibold">
                            <Play className="h-3 w-3" /> 回放 SSH 录像 #{f.linked_session_id}
                          </button>
                        ) : f.linked_session_type === 'tty' ? (
                          <button onClick={() => navigate(`/sessions?play=${f.linked_session_id}`)} className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-emerald-50 hover:bg-emerald-100 text-emerald-700 font-semibold">
                            <Play className="h-3 w-3" /> 回放 eBPF 录像 #{f.linked_session_id}
                          </button>
                        ) : (
                          <span className="text-sky-700 font-medium">已关联桌面录屏 #{f.linked_session_id}</span>
                        )
                      ) : (
                        <span className="text-slate-400">纯 L3/L4 流量</span>
                      )}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      )}

      {/* ==================== TAB 3: 零信任 ACL 防火墙策略 ==================== */}
      {tab === 'acl' && isAdmin && (
        <div className="space-y-4">
          <form onSubmit={handleCreateACL} className="bg-white rounded-xl border border-slate-200 p-4 space-y-3">
            <div className="text-xs font-semibold text-slate-800">新增 WireGuard L3/L4 零信任访问规则（自动编译下发 nftables）</div>
            <div className="grid grid-cols-2 md:grid-cols-4 gap-2.5 text-xs">
              <input required placeholder="规则名称" value={aclForm.name} onChange={(e) => setACLForm({ ...aclForm, name: e.target.value })} className="px-2.5 py-1.5 rounded-lg border border-slate-300" />
              <select value={aclForm.subject_type} onChange={(e) => setACLForm({ ...aclForm, subject_type: e.target.value })} className="px-2.5 py-1.5 rounded-lg border border-slate-300 bg-white">
                <option value="all">全部 VPN 用户</option>
                <option value="user">指定用户名</option>
                <option value="group">指定用户组 ID</option>
                <option value="peer">指定设备 ID / VPN IP</option>
              </select>
              <input placeholder="主体值 (all 可空)" value={aclForm.subject_val} onChange={(e) => setACLForm({ ...aclForm, subject_val: e.target.value })} className="px-2.5 py-1.5 rounded-lg border border-slate-300 font-mono" />
              <input required placeholder="目标网段，如 10.0.12.0/24" value={aclForm.dst_cidr} onChange={(e) => setACLForm({ ...aclForm, dst_cidr: e.target.value })} className="px-2.5 py-1.5 rounded-lg border border-slate-300 font-mono" />
              <select value={aclForm.protocol} onChange={(e) => setACLForm({ ...aclForm, protocol: e.target.value })} className="px-2.5 py-1.5 rounded-lg border border-slate-300 bg-white">
                <option value="tcp">TCP</option>
                <option value="udp">UDP</option>
                <option value="icmp">ICMP</option>
                <option value="any">ANY</option>
              </select>
              <input placeholder="端口，如 22 / 80,443 / *" value={aclForm.port_range} onChange={(e) => setACLForm({ ...aclForm, port_range: e.target.value })} className="px-2.5 py-1.5 rounded-lg border border-slate-300 font-mono" />
              <select value={aclForm.action} onChange={(e) => setACLForm({ ...aclForm, action: e.target.value })} className="px-2.5 py-1.5 rounded-lg border border-slate-300 bg-white">
                <option value="ALLOW">ALLOW (放行)</option>
                <option value="DENY">DENY (阻断)</option>
              </select>
              <button type="submit" className="inline-flex items-center justify-center gap-1 px-3 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-semibold">
                <Plus className="h-3.5 w-3.5" /> 添加 ACL
              </button>
            </div>
          </form>

          {/* ACL 实时仿真器 */}
          <form onSubmit={handleSimulateACL} className="bg-slate-50 rounded-xl border border-slate-200 p-3.5 flex flex-wrap items-center gap-2.5 text-xs">
            <span className="font-semibold text-slate-700 flex items-center gap-1"><Shield className="h-3.5 w-3.5 text-indigo-600" />策略仿真：</span>
            <input required placeholder="源 VPN IP (如 10.88.0.2)" value={simForm.vpn_ip} onChange={(e) => setSimForm({ ...simForm, vpn_ip: e.target.value })} className="w-40 px-2.5 py-1.5 rounded border border-slate-300 bg-white font-mono" />
            <input required placeholder="目标 IP" value={simForm.dst_ip} onChange={(e) => setSimForm({ ...simForm, dst_ip: e.target.value })} className="w-36 px-2.5 py-1.5 rounded border border-slate-300 bg-white font-mono" />
            <input type="number" value={simForm.dst_port} onChange={(e) => setSimForm({ ...simForm, dst_port: Number(e.target.value) })} className="w-20 px-2.5 py-1.5 rounded border border-slate-300 bg-white font-mono" />
            <button type="submit" className="px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 text-white font-semibold">测试判决</button>
            {simResult && (
              <span className={`px-2.5 py-1 rounded font-semibold ${simResult.action === 'ALLOW' ? 'bg-emerald-100 text-emerald-800' : 'bg-rose-100 text-rose-800'}`}>
                {simResult.peer} → {simResult.action} ({simResult.matched_rule})
              </span>
            )}
          </form>

          <div className="bg-white rounded-xl border border-slate-200 overflow-hidden">
            <table className="w-full text-xs text-left">
              <thead className="bg-slate-50 text-[11px] text-slate-500 border-b border-slate-200">
                <tr>
                  <th className="px-4 py-2.5">优先级 / 名称</th>
                  <th className="px-4 py-2.5">主体</th>
                  <th className="px-4 py-2.5">目标 CIDR / 协议端口</th>
                  <th className="px-4 py-2.5">动作</th>
                  <th className="px-4 py-2.5 text-right">操作</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {aclRules.map((r) => (
                  <tr key={r.id}>
                    <td className="px-4 py-2.5 font-semibold">[{r.priority}] {r.name}</td>
                    <td className="px-4 py-2.5 font-mono">{r.subject_type}: {r.subject_val || '*'}</td>
                    <td className="px-4 py-2.5 font-mono">{r.dst_cidr} ({r.protocol.toUpperCase()} {r.port_range})</td>
                    <td className="px-4 py-2.5">
                      <span className={`px-2 py-0.5 rounded text-[10px] font-semibold ${r.action === 'ALLOW' ? 'bg-emerald-50 text-emerald-700' : 'bg-rose-600 text-white'}`}>{r.action}</span>
                    </td>
                    <td className="px-4 py-2.5 text-right">
                      <button onClick={() => api.deleteWGACLRule(r.id).then(loadAll)} className="p-1 text-slate-400 hover:text-rose-600"><Trash2 className="h-3.5 w-3.5" /></button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* ==================== TAB 4: 内核 wg0 / nftables 配置 ==================== */}
      {tab === 'config' && isAdmin && cfg && (
        <div className="space-y-4">
          <form onSubmit={handleSaveConfig} className="bg-white rounded-xl border border-slate-200 p-4 space-y-3 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <label className="inline-flex items-center gap-2 font-semibold text-slate-900 cursor-pointer">
                <input type="checkbox" checked={cfg.enabled} onChange={(e) => setCfg({ ...cfg, enabled: e.target.checked })} className="rounded" />
                启用 WireGuard 零信任 VPN 网关
              </label>
              <span className="text-slate-500">{cfg.kernel_status_message || '服务端密钥已就绪'}</span>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <div>
                <label className="block text-slate-500 mb-1">网卡名 (Linux 内核态)</label>
                <input value={cfg.interface_name} onChange={(e) => setCfg({ ...cfg, interface_name: e.target.value })} className="w-full px-3 py-1.5 rounded-lg border border-slate-300 font-mono" />
              </div>
              <div>
                <label className="block text-slate-500 mb-1">监听 UDP 端口</label>
                <input type="number" value={cfg.listen_port} onChange={(e) => setCfg({ ...cfg, listen_port: Number(e.target.value) })} className="w-full px-3 py-1.5 rounded-lg border border-slate-300 font-mono" />
              </div>
              <div>
                <label className="block text-slate-500 mb-1">公网 Endpoint (供客户端接入)</label>
                <input value={cfg.public_endpoint} onChange={(e) => setCfg({ ...cfg, public_endpoint: e.target.value })} placeholder="vpn.company.com:51820" className="w-full px-3 py-1.5 rounded-lg border border-slate-300 font-mono" />
              </div>
              <div>
                <label className="block text-slate-500 mb-1">VPN 子网 CIDR</label>
                <input value={cfg.subnet_cidr} onChange={(e) => setCfg({ ...cfg, subnet_cidr: e.target.value })} className="w-full px-3 py-1.5 rounded-lg border border-slate-300 font-mono" />
              </div>
              <div>
                <label className="block text-slate-500 mb-1">服务端虚拟 IP</label>
                <input value={cfg.server_vpn_ip} onChange={(e) => setCfg({ ...cfg, server_vpn_ip: e.target.value })} className="w-full px-3 py-1.5 rounded-lg border border-slate-300 font-mono" />
              </div>
              <div>
                <label className="block text-slate-500 mb-1">下发客户端路由 (AllowedIPs)</label>
                <input value={cfg.allowed_cidrs} onChange={(e) => setCfg({ ...cfg, allowed_cidrs: e.target.value })} className="w-full px-3 py-1.5 rounded-lg border border-slate-300 font-mono" />
              </div>
            </div>

            <div className="flex flex-wrap gap-4 pt-1">
              <label className="inline-flex items-center gap-2 cursor-pointer">
                <input type="checkbox" checked={cfg.enforce_bastion_only} onChange={(e) => setCfg({ ...cfg, enforce_bastion_only: e.target.checked })} className="rounded" />
                零信任默认策略：未匹配 ALLOW ACL 时仅放行访问堡垒机端口 ({cfg.bastion_ports})，强制汇聚录像
              </label>
            </div>

            <div className="flex flex-wrap items-center gap-2 pt-2">
              <button type="submit" className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white font-semibold">
                <CheckCircle2 className="h-4 w-4" /> 保存配置
              </button>
              <button type="button" onClick={handleSyncKernel} className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-white font-semibold">
                <RefreshCw className="h-3.5 w-3.5" /> 立即同步至内核 WireGuard + 防火墙 (nftables / pf(4))
              </button>
              <button
                type="button"
                onClick={() =>
                  api.exportWGServerConf().then((res) => {
                    setExported(res)
                    setFwPreviewTab(res.firewall_backend === 'pf(4)' ? 'pf' : 'nft')
                  })
                }
                className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-slate-100 hover:bg-slate-200 text-slate-700 font-medium"
              >
                <Download className="h-3.5 w-3.5" /> 预览/导出 wg0.conf + pf(4) / nftables 策略
              </button>
            </div>
          </form>

          {exported && (
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
              <div className="bg-slate-950 rounded-xl p-4 text-xs">
                <div className="text-slate-300 font-semibold mb-2">
                  服务端 wg0.conf（密钥脱敏预览 · 宿主 {exported.server_os}）
                </div>
                <pre className="font-mono text-emerald-300 text-[11px] overflow-x-auto">{exported.wg_conf}</pre>
              </div>
              <div className="bg-slate-950 rounded-xl p-4 text-xs">
                <div className="flex items-center justify-between gap-2 mb-2">
                  <span className="text-slate-300 font-semibold">
                    {fwPreviewTab === 'pf'
                      ? 'BSD pf(4) 零信任锚点 (anchor "op_audit_wg_acl")'
                      : 'Linux nftables 零信任防火墙 (table inet op_audit_wg_acl)'}
                  </span>
                  <div className="flex items-center gap-1">
                    <button
                      type="button"
                      onClick={() => setFwPreviewTab('pf')}
                      className={`px-2 py-0.5 rounded text-[10px] font-semibold ${
                        fwPreviewTab === 'pf' ? 'bg-sky-500 text-white' : 'bg-slate-800 text-slate-400 hover:text-white'
                      }`}
                    >
                      BSD pf(4)
                    </button>
                    <button
                      type="button"
                      onClick={() => setFwPreviewTab('nft')}
                      className={`px-2 py-0.5 rounded text-[10px] font-semibold ${
                        fwPreviewTab === 'nft' ? 'bg-amber-500 text-slate-950' : 'bg-slate-800 text-slate-400 hover:text-white'
                      }`}
                    >
                      Linux nftables
                    </button>
                  </div>
                </div>
                <pre
                  className={`font-mono text-[11px] overflow-x-auto ${
                    fwPreviewTab === 'pf' ? 'text-sky-300' : 'text-amber-300'
                  }`}
                >
                  {fwPreviewTab === 'pf' ? exported.pf_rules : exported.nft_rules}
                </pre>
              </div>
            </div>
          )}
        </div>
      )}

      {playSSHSessId && <SSHAsciinemaModal sessionId={playSSHSessId} onClose={() => setPlaySSHSessId(null)} />}
    </div>
  )
}
