import { useEffect, useState } from 'react'
import { AlertCircle, CheckCircle2, Code2, Eye, History, RefreshCw, Save, Shield } from 'lucide-react'
import { api } from '../api'
import { useAuth } from '../context/AuthContext'
import type { PolicyVersion, RulesResponse } from '../types'
import { formatDateTime, severityBadgeClass } from '../utils/format'

export function RulesPage() {
  const { isAdmin } = useAuth()
  const [data, setData] = useState<RulesResponse | null>(null)
  const [versions, setVersions] = useState<PolicyVersion[]>([])
  const [yamlDraft, setYamlDraft] = useState('')
  const [comment, setComment] = useState('')
  const [tab, setTab] = useState<'visual' | 'yaml'>('visual')
  const [loading, setLoading] = useState(true)
  const [saving, setSaving] = useState(false)
  const [msg, setMsg] = useState<{ type: 'ok' | 'err'; text: string } | null>(null)

  const load = async () => {
    setLoading(true)
    try {
      const [res, verRes] = await Promise.all([
        api.getRules(),
        api.listPolicyVersions().catch(() => ({ items: [] as PolicyVersion[] })),
      ])
      setData(res)
      setYamlDraft(res.raw_yaml)
      setVersions(verRes.items || [])
    } catch (err) {
      setMsg({ type: 'err', text: err instanceof Error ? err.message : '加载规则失败' })
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    load()
  }, [])

  const handleSave = async () => {
    setSaving(true)
    setMsg(null)
    try {
      const res = await api.updateRulesYAML(yamlDraft, comment)
      const warnText = res.warnings?.length ? `（警告: ${res.warnings.join('; ')}）` : ''
      setMsg({
        type: 'ok',
        text: `已发布集群策略 v${res.policy_version}，在线远端 Agent 将在下一次心跳自动拉取并原子热更新内核${
          res.reloaded_in_kernel ? '（本机内核已即时刷新）' : ''
        }！${warnText}`,
      })
      setComment('')
      await load()
    } catch (err) {
      setMsg({ type: 'err', text: err instanceof Error ? err.message : '保存失败' })
    } finally {
      setSaving(false)
    }
  }

  const handleReload = async () => {
    setSaving(true)
    setMsg(null)
    try {
      const res = await api.reloadRules()
      setMsg({
        type: 'ok',
        text: res.reloaded_in_kernel
          ? '已从磁盘重新加载并原子同步至内核'
          : '已校验磁盘规则文件（当前为独立 Web 模式）',
      })
      await load()
    } catch (err) {
      setMsg({ type: 'err', text: err instanceof Error ? err.message : '重载失败' })
    } finally {
      setSaving(false)
    }
  }

  if (loading && !data) {
    return <div className="py-20 text-center text-sm text-slate-500">正在加载拦截策略配置...</div>
  }

  const cfg = data?.config
  const sum = data?.summary

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <div className="flex items-center gap-2">
            <h1 className="text-xl font-bold text-slate-900">拦截与审计策略配置</h1>
            <span className="px-2 py-0.5 rounded bg-indigo-50 border border-indigo-200 font-mono text-[11px] font-semibold text-indigo-700">
              集群版本 v{data?.policy_version || 1}
            </span>
            {!isAdmin && (
              <span className="px-2 py-0.5 rounded bg-slate-100 border border-slate-200 text-[11px] font-medium text-slate-600">
                只读视图
              </span>
            )}
          </div>
          <p className="text-xs text-slate-500 mt-0.5 font-mono">{data?.rules_path}</p>
        </div>

        <div className="flex items-center gap-2">
          <div className="inline-flex rounded-lg border border-slate-200 bg-white p-0.5 shadow-sm">
            <button
              onClick={() => setTab('visual')}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium ${
                tab === 'visual' ? 'bg-indigo-600 text-white' : 'text-slate-600 hover:bg-slate-50'
              }`}
            >
              <Eye className="h-3.5 w-3.5" />
              可视化总览
            </button>
            <button
              onClick={() => setTab('yaml')}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium ${
                tab === 'yaml' ? 'bg-indigo-600 text-white' : 'text-slate-600 hover:bg-slate-50'
              }`}
            >
              <Code2 className="h-3.5 w-3.5" />
              YAML 编辑器
            </button>
          </div>

          {isAdmin && (
            <button
              onClick={handleReload}
              disabled={saving}
              className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs font-medium bg-white border border-slate-200 hover:bg-slate-50 text-slate-700 shadow-sm"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${saving ? 'animate-spin' : ''}`} />
              重新加载
            </button>
          )}
        </div>
      </div>

      {msg && (
        <div
          className={`p-3.5 rounded-xl border text-xs flex items-center gap-2 ${
            msg.type === 'ok'
              ? 'bg-emerald-50 border-emerald-200 text-emerald-800'
              : 'bg-rose-50 border-rose-200 text-rose-800'
          }`}
        >
          {msg.type === 'ok' ? (
            <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-600" />
          ) : (
            <AlertCircle className="h-4 w-4 shrink-0 text-rose-600" />
          )}
          <span>{msg.text}</span>
        </div>
      )}

      {/* BPF Map Slot Utilization */}
      {sum && (
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
          {[
            { label: '命令规则槽位 (cmd_rules_map)', used: sum.cmd_slots, max: sum.max_cmd_slots },
            { label: '目标路径槽位 (target_rules_map)', used: sum.target_slots, max: sum.max_target_slots },
            { label: 'VFS 防护槽位 (vfs_rules_map)', used: sum.vfs_slots, max: sum.max_vfs_slots },
            { label: '豁免进程槽位 (exempt_comms_map)', used: sum.exempt_slots, max: sum.max_exempt_slots },
          ].map((m) => (
            <div key={m.label} className="bg-white rounded-xl border border-slate-200 p-4 shadow-sm">
              <div className="text-[11px] text-slate-500 font-medium">{m.label}</div>
              <div className="mt-1.5 flex items-baseline justify-between">
                <span className="text-lg font-bold font-mono text-slate-900">
                  {m.used} <span className="text-xs font-normal text-slate-400">/ {m.max}</span>
                </span>
                <span className="text-[11px] font-mono text-indigo-600">
                  {Math.round((m.used / Math.max(1, m.max)) * 100)}%
                </span>
              </div>
              <div className="mt-2 h-1.5 rounded-full bg-slate-100 overflow-hidden">
                <div
                  className="h-full rounded-full bg-indigo-600"
                  style={{ width: `${Math.min(100, Math.round((m.used / Math.max(1, m.max)) * 100))}%` }}
                />
              </div>
            </div>
          ))}
        </div>
      )}

      {tab === 'visual' && cfg ? (
        <div className="space-y-5">
          {/* LSM & Recording Overview */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <div className="bg-white rounded-xl border border-slate-200 p-5 shadow-sm">
              <div className="flex items-center gap-2 mb-3">
                <Shield className="h-4 w-4 text-emerald-600" />
                <h2 className="text-sm font-semibold text-slate-900">BPF LSM 同步防护配置</h2>
              </div>
              <div className="grid grid-cols-3 gap-3 text-xs mb-3">
                <div className="p-2.5 rounded-lg bg-slate-50 border border-slate-200">
                  <div className="text-slate-400 text-[11px]">运行模式</div>
                  <div className="font-mono font-semibold text-slate-800 mt-0.5">{cfg.lsm.mode || 'auto'}</div>
                </div>
                <div className="p-2.5 rounded-lg bg-slate-50 border border-slate-200">
                  <div className="text-slate-400 text-[11px]">VFS 对象防护</div>
                  <div className="font-semibold text-slate-800 mt-0.5">
                    {cfg.lsm.vfs_protection === false ? '已关闭' : '已开启'}
                  </div>
                </div>
                <div className="p-2.5 rounded-lg bg-slate-50 border border-slate-200">
                  <div className="text-slate-400 text-[11px]">作用域 (scope)</div>
                  <div className="font-mono font-semibold text-slate-800 mt-0.5">
                    {cfg.lsm.scope || 'login_or_tty'}
                  </div>
                </div>
              </div>
              <div className="text-xs text-slate-500 mb-1.5">VFS 豁免进程 (exempt_comms)：</div>
              <div className="flex flex-wrap gap-1.5">
                {(cfg.lsm.exempt_comms || []).map((c) => (
                  <span
                    key={c}
                    className="px-2 py-0.5 rounded bg-slate-100 border border-slate-200 font-mono text-[11px] text-slate-700"
                  >
                    {c}
                  </span>
                ))}
              </div>
            </div>

            <div className="bg-white rounded-xl border border-slate-200 p-5 shadow-sm">
              <h2 className="text-sm font-semibold text-slate-900 mb-3">终端录像与告警联动</h2>
              <div className="grid grid-cols-2 gap-3 text-xs">
                <div className="p-2.5 rounded-lg bg-slate-50 border border-slate-200">
                  <div className="text-slate-400 text-[11px]">录像开关</div>
                  <div className="font-semibold text-slate-800 mt-0.5">
                    {cfg.recording.enabled === false ? '暂停录像' : '开启全量录像'}
                  </div>
                </div>
                <div className="p-2.5 rounded-lg bg-slate-50 border border-slate-200">
                  <div className="text-slate-400 text-[11px]">空闲归档 / 刷盘周期</div>
                  <div className="font-mono font-semibold text-slate-800 mt-0.5">
                    {cfg.recording.idle_timeout || '10m'} / {cfg.recording.flush_interval || '30s'}
                  </div>
                </div>
                <div className="p-2.5 rounded-lg bg-slate-50 border border-slate-200">
                  <div className="text-slate-400 text-[11px]">录像注入红色横幅</div>
                  <div className="font-semibold text-slate-800 mt-0.5">
                    {cfg.alerting.inject_tty_banner === false ? '关闭' : '开启'}
                  </div>
                </div>
                <div className="p-2.5 rounded-lg bg-slate-50 border border-slate-200">
                  <div className="text-slate-400 text-[11px]">记录非交互阻断</div>
                  <div className="font-semibold text-slate-800 mt-0.5">
                    {cfg.alerting.log_non_tty_blocks === false ? '关闭' : '开启'}
                  </div>
                </div>
              </div>
            </div>
          </div>

          {/* Command Rules Table */}
          <div className="bg-white rounded-xl border border-slate-200 shadow-sm overflow-hidden">
            <div className="px-5 py-3.5 border-b border-slate-200 font-semibold text-sm text-slate-900">
              高危命令拦截规则 (command_rules · {cfg.command_rules?.length || 0} 条)
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="bg-slate-50 text-[11px] uppercase text-slate-500 border-b border-slate-200">
                    <th className="py-2.5 px-4">规则 ID / 名称</th>
                    <th className="py-2.5 px-4">匹配命令</th>
                    <th className="py-2.5 px-4">条件标志</th>
                    <th className="py-2.5 px-4">受保护目标</th>
                    <th className="py-2.5 px-4">动作 / 级别</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {(cfg.command_rules || []).map((r) => {
                    const bins = [...(r.binary ? [r.binary] : []), ...(r.binaries || [])]
                    return (
                      <tr key={r.id} className={!r.enabled ? 'opacity-50' : ''}>
                        <td className="py-3 px-4">
                          <div className="font-mono font-semibold text-slate-900">{r.id}</div>
                          <div className="text-slate-500">{r.name}</div>
                        </td>
                        <td className="py-3 px-4 font-mono">
                          <div className="flex flex-wrap gap-1">
                            {bins.map((b) => (
                              <span key={b} className="px-1.5 py-0.5 rounded bg-indigo-50 text-indigo-700 border border-indigo-200">
                                {b}
                              </span>
                            ))}
                          </div>
                        </td>
                        <td className="py-3 px-4 font-mono text-[11px] text-slate-600">
                          {r.require_recursive_flag && <span className="mr-1.5">-r/-R</span>}
                          {r.require_force_flag && <span className="mr-1.5">-f</span>}
                          {r.require_flush_flag && <span className="mr-1.5">-F/flush</span>}
                          {r.match_dd_of && <span className="mr-1.5">of=</span>}
                          {!r.require_recursive_flag && !r.require_force_flag && !r.require_flush_flag && !r.match_dd_of && '-'}
                        </td>
                        <td className="py-3 px-4 font-mono text-[11px] max-w-md">
                          {!r.targets || r.targets.length === 0 ? (
                            <span className="text-slate-400">任意参数 (ANY_TARGET)</span>
                          ) : (
                            <div className="flex flex-wrap gap-1">
                              {r.targets.map((t, idx) => (
                                <span
                                  key={idx}
                                  className="px-1.5 py-0.5 rounded bg-slate-100 text-slate-700 border border-slate-200"
                                >
                                  {t.path}
                                  <span className="text-slate-400 ml-1">({t.match_mode || 'prefix'})</span>
                                </span>
                              ))}
                            </div>
                          )}
                        </td>
                        <td className="py-3 px-4 whitespace-nowrap">
                          <div className="flex items-center gap-1.5">
                            <span
                              className={`px-1.5 py-0.5 rounded text-[11px] font-semibold ${
                                r.action.toUpperCase() === 'KILL'
                                  ? 'bg-rose-600 text-white'
                                  : 'bg-amber-500 text-white'
                              }`}
                            >
                              {r.action}
                            </span>
                            <span className={`px-1.5 py-0.5 rounded text-[11px] font-medium ${severityBadgeClass(r.severity)}`}>
                              {r.severity}
                            </span>
                          </div>
                        </td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            </div>
          </div>

          {/* VFS Rules Table */}
          <div className="bg-white rounded-xl border border-slate-200 shadow-sm overflow-hidden">
            <div className="px-5 py-3.5 border-b border-slate-200 font-semibold text-sm text-slate-900">
              BPF LSM VFS 内核对象防护规则 (vfs_rules · {cfg.vfs_rules?.length || 0} 条)
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="bg-slate-50 text-[11px] uppercase text-slate-500 border-b border-slate-200">
                    <th className="py-2.5 px-4">规则 ID / 名称</th>
                    <th className="py-2.5 px-4">拦截 VFS 操作</th>
                    <th className="py-2.5 px-4">受保护内核对象</th>
                    <th className="py-2.5 px-4">动作 / 级别</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {(cfg.vfs_rules || []).map((r) => (
                    <tr key={r.id} className={!r.enabled ? 'opacity-50' : ''}>
                      <td className="py-3 px-4">
                        <div className="font-mono font-semibold text-slate-900">{r.id}</div>
                        <div className="text-slate-500">{r.name}</div>
                      </td>
                      <td className="py-3 px-4 font-mono">
                        <div className="flex flex-wrap gap-1">
                          {(r.ops || []).map((op) => (
                            <span key={op} className="px-1.5 py-0.5 rounded bg-emerald-50 text-emerald-700 border border-emerald-200">
                              {op}
                            </span>
                          ))}
                        </div>
                      </td>
                      <td className="py-3 px-4 font-mono text-[11px]">
                        <div className="flex flex-wrap gap-1">
                          {(r.targets || []).map((t, idx) => (
                            <span
                              key={idx}
                              className="px-1.5 py-0.5 rounded bg-slate-100 text-slate-700 border border-slate-200"
                            >
                              {t.path}
                              <span className="text-slate-400 ml-1">({t.match_mode})</span>
                            </span>
                          ))}
                        </div>
                      </td>
                      <td className="py-3 px-4 whitespace-nowrap">
                        <div className="flex items-center gap-1.5">
                          <span
                            className={`px-1.5 py-0.5 rounded text-[11px] font-semibold ${
                              r.action.toUpperCase() === 'KILL'
                                ? 'bg-rose-600 text-white'
                                : 'bg-amber-500 text-white'
                            }`}
                          >
                            {r.action === 'KILL' ? 'EPERM' : r.action}
                          </span>
                          <span className={`px-1.5 py-0.5 rounded text-[11px] font-medium ${severityBadgeClass(r.severity)}`}>
                            {r.severity}
                          </span>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      ) : (
        /* YAML Editor Tab */
        <div className="space-y-4">
          <div className="bg-white rounded-xl border border-slate-200 shadow-sm overflow-hidden">
            <div className="px-5 py-3.5 bg-slate-900 text-slate-200 flex flex-wrap items-center justify-between gap-3">
              <span className="text-xs font-mono">
                rules.yaml {isAdmin ? '（保存后自动递增版本号并推送全集群在线 Agent 热更新）' : '（只读查看）'}
              </span>
              {isAdmin && (
                <div className="flex items-center gap-2">
                  <input
                    type="text"
                    value={comment}
                    onChange={(e) => setComment(e.target.value)}
                    placeholder="变更说明（可选）..."
                    className="px-2.5 py-1.5 rounded-lg bg-slate-800 border border-slate-700 text-xs text-slate-100 placeholder:text-slate-500 w-52 focus:outline-none focus:ring-1 focus:ring-indigo-500"
                  />
                  <button
                    onClick={handleSave}
                    disabled={saving}
                    className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg text-xs font-semibold bg-indigo-600 hover:bg-indigo-500 text-white disabled:opacity-50"
                  >
                    <Save className="h-3.5 w-3.5" />
                    {saving ? '发布中...' : '发布新版本并全集群下发'}
                  </button>
                </div>
              )}
            </div>
            <textarea
              value={yamlDraft}
              readOnly={!isAdmin}
              onChange={(e) => setYamlDraft(e.target.value)}
              spellCheck={false}
              className="w-full h-[560px] p-4 font-mono text-xs bg-slate-950 text-slate-100 focus:outline-none resize-y leading-relaxed"
            />
          </div>

          {versions.length > 0 && (
            <div className="bg-white rounded-xl border border-slate-200 shadow-sm overflow-hidden">
              <div className="px-5 py-3 border-b border-slate-200 flex items-center gap-2 text-xs font-semibold text-slate-800">
                <History className="h-4 w-4 text-indigo-600" />
                策略发布版本历史（最近 {versions.length} 次）
              </div>
              <div className="divide-y divide-slate-100 text-xs">
                {versions.map((v) => (
                  <div key={v.id} className="px-5 py-2.5 flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-3">
                      <span className="px-2 py-0.5 rounded bg-indigo-50 text-indigo-700 border border-indigo-200 font-mono font-semibold">
                        v{v.version}
                      </span>
                      <span className="text-slate-800">{v.comment || '策略更新'}</span>
                      <span className="font-mono text-[11px] text-slate-400">sha256:{v.sha256.slice(0, 12)}</span>
                    </div>
                    <div className="text-[11px] text-slate-500 font-mono">
                      by {v.created_by} · {formatDateTime(v.created_at)}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  )
}
