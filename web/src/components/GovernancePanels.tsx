import React, { useCallback, useEffect, useState } from 'react'
import {
  CheckCircle2,
  Clock,
  KeyRound,
  Lock,
  Plus,
  RefreshCw,
  Shield,
  Trash2,
  Users,
} from 'lucide-react'
import { api } from '../api'
import type {
  AccessPolicy,
  AuthSecuritySettings,
  SSHAsset,
  User,
  UserGroup,
} from '../types'
import { formatDateTime } from '../utils/format'

export function UserGroupsPanel({ users }: { users: User[] }) {
  const [groups, setGroups] = useState<UserGroup[]>([])
  const [name, setName] = useState('')
  const [desc, setDesc] = useState('')
  const [selectedIds, setSelectedIds] = useState<number[]>([])
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null)
  const [saving, setSaving] = useState(false)

  const load = useCallback(async () => {
    try {
      const res = await api.listUserGroups()
      setGroups(res.items || [])
    } catch {
      // ignore
    }
  }, [])

  useEffect(() => {
    load()
  }, [load])

  const toggleMember = (id: number) => {
    setSelectedIds((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]))
  }

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault()
    setSaving(true)
    setMsg(null)
    try {
      await api.createUserGroup({ name: name.trim(), description: desc.trim(), member_ids: selectedIds })
      setName('')
      setDesc('')
      setSelectedIds([])
      setMsg({ ok: true, text: '用户组创建成功' })
      load()
    } catch (err) {
      setMsg({ ok: false, text: err instanceof Error ? err.message : '创建用户组失败' })
    } finally {
      setSaving(false)
    }
  }

  const handleDelete = async (g: UserGroup) => {
    if (!window.confirm(`确认删除用户组「${g.name}」及其关联授权规则？`)) return
    try {
      await api.deleteUserGroup(g.id)
      load()
    } catch (err) {
      setMsg({ ok: false, text: err instanceof Error ? err.message : '删除失败' })
    }
  }

  const userNameMap = new Map(users.map((u) => [u.id, u.username]))

  return (
    <div className="space-y-4">
      {msg && (
        <div
          className={`px-3.5 py-2.5 rounded-lg text-xs border ${
            msg.ok ? 'bg-emerald-50 border-emerald-200 text-emerald-800' : 'bg-rose-50 border-rose-200 text-rose-800'
          }`}
        >
          {msg.text}
        </div>
      )}

      <form onSubmit={handleCreate} className="bg-white rounded-xl border border-slate-200 p-4 space-y-3">
        <div className="text-xs font-semibold text-slate-800 flex items-center gap-1.5">
          <Users className="h-4 w-4 text-indigo-600" />
          新建用户组（便于批量绑定资产组权限）
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <input
            required
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="组名，如 sre-team / backend-dev"
            className="px-3 py-2 rounded-lg border border-slate-300 text-xs"
          />
          <input
            value={desc}
            onChange={(e) => setDesc(e.target.value)}
            placeholder="描述说明（可选）"
            className="px-3 py-2 rounded-lg border border-slate-300 text-xs"
          />
        </div>
        <div>
          <div className="text-[11px] text-slate-500 mb-1.5">勾选组成员：</div>
          <div className="flex flex-wrap gap-2">
            {users.map((u) => {
              const checked = selectedIds.includes(u.id)
              return (
                <label
                  key={u.id}
                  className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg border text-xs cursor-pointer ${
                    checked
                      ? 'bg-indigo-50 border-indigo-300 text-indigo-800 font-medium'
                      : 'bg-slate-50 border-slate-200 text-slate-600'
                  }`}
                >
                  <input
                    type="checkbox"
                    checked={checked}
                    onChange={() => toggleMember(u.id)}
                    className="rounded border-slate-300 text-indigo-600"
                  />
                  {u.username}
                </label>
              )
            })}
          </div>
        </div>
        <button
          type="submit"
          disabled={saving}
          className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-semibold bg-indigo-600 hover:bg-indigo-700 text-white disabled:opacity-50"
        >
          <Plus className="h-3.5 w-3.5" />
          创建用户组
        </button>
      </form>

      <div className="bg-white rounded-xl border border-slate-200 overflow-hidden">
        <table className="w-full text-xs text-left">
          <thead className="bg-slate-50 text-[11px] text-slate-500 border-b border-slate-200">
            <tr>
              <th className="py-3 px-4 font-semibold">用户组</th>
              <th className="py-3 px-4 font-semibold">成员</th>
              <th className="py-3 px-4 font-semibold">说明</th>
              <th className="py-3 px-4 font-semibold text-right">操作</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {groups.length === 0 ? (
              <tr>
                <td colSpan={4} className="py-8 text-center text-slate-400">
                  暂无用户组
                </td>
              </tr>
            ) : (
              groups.map((g) => (
                <tr key={g.id} className="hover:bg-slate-50">
                  <td className="py-3 px-4 font-semibold text-slate-900">{g.name}</td>
                  <td className="py-3 px-4">
                    <div className="flex flex-wrap gap-1">
                      {(g.member_ids || []).length === 0 ? (
                        <span className="text-slate-400">无成员</span>
                      ) : (
                        (g.member_ids || []).map((id) => (
                          <span key={id} className="px-2 py-0.5 rounded bg-slate-100 text-slate-700 font-mono">
                            {userNameMap.get(id) || `#${id}`}
                          </span>
                        ))
                      )}
                    </div>
                  </td>
                  <td className="py-3 px-4 text-slate-500">{g.description || '-'}</td>
                  <td className="py-3 px-4 text-right">
                    <button
                      onClick={() => handleDelete(g)}
                      className="p-1.5 rounded-md text-slate-400 hover:text-rose-600 hover:bg-rose-50"
                      title="删除用户组"
                    >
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
  )
}

export function AccessPoliciesPanel({ users }: { users: User[] }) {
  const [policies, setPolicies] = useState<AccessPolicy[]>([])
  const [groups, setGroups] = useState<UserGroup[]>([])
  const [assets, setAssets] = useState<SSHAsset[]>([])
  const [assetGroups, setAssetGroups] = useState<string[]>([])
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null)

  const [name, setName] = useState('')
  const [subjectType, setSubjectType] = useState<'user' | 'group'>('user')
  const [userId, setUserId] = useState<string>('')
  const [userGroupId, setUserGroupId] = useState<string>('')
  const [targetType, setTargetType] = useState<'asset' | 'group'>('group')
  const [assetId, setAssetId] = useState<string>('')
  const [assetGroup, setAssetGroup] = useState<string>('*')
  const [allowSSH, setAllowSSH] = useState(true)
  const [allowUpload, setAllowUpload] = useState(true)
  const [allowDownload, setAllowDownload] = useState(true)
  const [allowDelete, setAllowDelete] = useState(false)
  const [forceBlock, setForceBlock] = useState(true)
  const [startsAt, setStartsAt] = useState('')
  const [expiresAt, setExpiresAt] = useState('')
  const [saving, setSaving] = useState(false)

  const loadAll = useCallback(async () => {
    try {
      const [pRes, gRes, aRes] = await Promise.all([
        api.listAccessPolicies(),
        api.listUserGroups(),
        api.listSSHAssets(),
      ])
      setPolicies(pRes.items || [])
      setGroups(gRes.items || [])
      setAssets(aRes.items || [])
      setAssetGroups(aRes.groups || [])
    } catch {
      // ignore
    }
  }, [])

  useEffect(() => {
    loadAll()
  }, [loadAll])

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault()
    setSaving(true)
    setMsg(null)
    try {
      const payload: Record<string, unknown> = {
        name: name.trim(),
        enabled: true,
        allow_ssh: allowSSH,
        allow_sftp_upload: allowUpload,
        allow_sftp_download: allowDownload,
        allow_sftp_delete: allowDelete,
        force_block_danger: forceBlock,
        starts_at: startsAt || undefined,
        expires_at: expiresAt || undefined,
      }
      if (subjectType === 'user') {
        payload.user_id = Number(userId)
      } else {
        payload.user_group_id = Number(userGroupId)
      }
      if (targetType === 'asset') {
        payload.asset_id = Number(assetId)
      } else {
        payload.asset_group = assetGroup
      }
      await api.createAccessPolicy(payload)
      setName('')
      setStartsAt('')
      setExpiresAt('')
      setMsg({ ok: true, text: '细粒度资产授权规则已生效（自动应用于 WebSSH、SFTP 与 :2222 网关）' })
      loadAll()
    } catch (err) {
      setMsg({ ok: false, text: err instanceof Error ? err.message : '创建授权规则失败' })
    } finally {
      setSaving(false)
    }
  }

  const handleDelete = async (id: number) => {
    if (!window.confirm('确认删除该授权规则？')) return
    await api.deleteAccessPolicy(id)
    loadAll()
  }

  return (
    <div className="space-y-4">
      {msg && (
        <div
          className={`px-3.5 py-2.5 rounded-lg text-xs border ${
            msg.ok ? 'bg-emerald-50 border-emerald-200 text-emerald-800' : 'bg-rose-50 border-rose-200 text-rose-800'
          }`}
        >
          {msg.text}
        </div>
      )}

      <form onSubmit={handleCreate} className="bg-white rounded-xl border border-slate-200 p-4 space-y-3">
        <div className="text-xs font-semibold text-slate-800 flex items-center gap-1.5">
          <Lock className="h-4 w-4 text-indigo-600" />
          新增细粒度资产授权规则（支持临时有效期 + SFTP 上传/下载/删除精细控制）
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
          <input
            required
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="规则名，如：外包研发临时只读 SFTP"
            className="px-3 py-2 rounded-lg border border-slate-300 text-xs"
          />
          <div className="flex gap-1.5">
            <select
              value={subjectType}
              onChange={(e) => setSubjectType(e.target.value as 'user' | 'group')}
              className="px-2 py-2 rounded-lg border border-slate-300 text-xs bg-white"
            >
              <option value="user">按用户</option>
              <option value="group">按用户组</option>
            </select>
            {subjectType === 'user' ? (
              <select
                required
                value={userId}
                onChange={(e) => setUserId(e.target.value)}
                className="flex-1 px-2 py-2 rounded-lg border border-slate-300 text-xs bg-white"
              >
                <option value="">选择用户...</option>
                {users.map((u) => (
                  <option key={u.id} value={u.id}>
                    {u.username} ({u.role})
                  </option>
                ))}
              </select>
            ) : (
              <select
                required
                value={userGroupId}
                onChange={(e) => setUserGroupId(e.target.value)}
                className="flex-1 px-2 py-2 rounded-lg border border-slate-300 text-xs bg-white"
              >
                <option value="">选择用户组...</option>
                {groups.map((g) => (
                  <option key={g.id} value={g.id}>
                    {g.name}
                  </option>
                ))}
              </select>
            )}
          </div>
          <div className="flex gap-1.5">
            <select
              value={targetType}
              onChange={(e) => setTargetType(e.target.value as 'asset' | 'group')}
              className="px-2 py-2 rounded-lg border border-slate-300 text-xs bg-white"
            >
              <option value="group">按资产组</option>
              <option value="asset">按单资产</option>
            </select>
            {targetType === 'asset' ? (
              <select
                required
                value={assetId}
                onChange={(e) => setAssetId(e.target.value)}
                className="flex-1 px-2 py-2 rounded-lg border border-slate-300 text-xs bg-white"
              >
                <option value="">选择服务器...</option>
                {assets.map((a) => (
                  <option key={a.id} value={a.id}>
                    #{a.id} {a.name} ({a.host})
                  </option>
                ))}
              </select>
            ) : (
              <select
                value={assetGroup}
                onChange={(e) => setAssetGroup(e.target.value)}
                className="flex-1 px-2 py-2 rounded-lg border border-slate-300 text-xs bg-white"
              >
                <option value="*">全部资产分组 (*)</option>
                {assetGroups.map((g) => (
                  <option key={g} value={g}>
                    分组: {g}
                  </option>
                ))}
              </select>
            )}
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <div>
            <label className="block text-[11px] text-slate-500 mb-1">生效时间（留空立即生效）</label>
            <input
              type="datetime-local"
              value={startsAt}
              onChange={(e) => setStartsAt(e.target.value)}
              className="w-full px-3 py-1.5 rounded-lg border border-slate-300 text-xs"
            />
          </div>
          <div>
            <label className="block text-[11px] text-slate-500 mb-1">过期时间（留空长期有效，过期自动回收权限）</label>
            <input
              type="datetime-local"
              value={expiresAt}
              onChange={(e) => setExpiresAt(e.target.value)}
              className="w-full px-3 py-1.5 rounded-lg border border-slate-300 text-xs"
            />
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-4 text-xs text-slate-700">
          <label className="inline-flex items-center gap-1.5 cursor-pointer">
            <input type="checkbox" checked={allowSSH} onChange={(e) => setAllowSSH(e.target.checked)} className="rounded" />
            允许 SSH 登录
          </label>
          <label className="inline-flex items-center gap-1.5 cursor-pointer">
            <input type="checkbox" checked={allowUpload} onChange={(e) => setAllowUpload(e.target.checked)} className="rounded" />
            允许 SFTP 上传/建目录
          </label>
          <label className="inline-flex items-center gap-1.5 cursor-pointer">
            <input type="checkbox" checked={allowDownload} onChange={(e) => setAllowDownload(e.target.checked)} className="rounded" />
            允许 SFTP 下载
          </label>
          <label className="inline-flex items-center gap-1.5 cursor-pointer">
            <input type="checkbox" checked={allowDelete} onChange={(e) => setAllowDelete(e.target.checked)} className="rounded" />
            允许 SFTP 删除/重命名
          </label>
          <label className="inline-flex items-center gap-1.5 cursor-pointer">
            <input type="checkbox" checked={forceBlock} onChange={(e) => setForceBlock(e.target.checked)} className="rounded" />
            强制高危命令阻断
          </label>
        </div>

        <button
          type="submit"
          disabled={saving}
          className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-semibold bg-indigo-600 hover:bg-indigo-700 text-white disabled:opacity-50"
        >
          <Plus className="h-3.5 w-3.5" />
          创建授权规则
        </button>
      </form>

      <div className="bg-white rounded-xl border border-slate-200 overflow-hidden">
        <table className="w-full text-xs text-left">
          <thead className="bg-slate-50 text-[11px] text-slate-500 border-b border-slate-200">
            <tr>
              <th className="py-3 px-4 font-semibold">规则名</th>
              <th className="py-3 px-4 font-semibold">授权主体</th>
              <th className="py-3 px-4 font-semibold">目标资产</th>
              <th className="py-3 px-4 font-semibold">细粒度权限</th>
              <th className="py-3 px-4 font-semibold">有效期</th>
              <th className="py-3 px-4 font-semibold text-right">操作</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {policies.length === 0 ? (
              <tr>
                <td colSpan={6} className="py-8 text-center text-slate-400">
                  暂无细粒度授权规则（可上方添加，支持按用户/组、临时有效期、SFTP 上传下载删除控制）
                </td>
              </tr>
            ) : (
              policies.map((p) => (
                <tr key={p.id} className="hover:bg-slate-50">
                  <td className="py-3 px-4">
                    <div className="font-semibold text-slate-900">{p.name}</div>
                    <span
                      className={`inline-flex px-1.5 py-0.5 rounded text-[10px] font-medium mt-0.5 ${
                        p.active_now ? 'bg-emerald-50 text-emerald-700' : 'bg-slate-100 text-slate-500'
                      }`}
                    >
                      {p.active_now ? '生效中' : '未生效/已过期'}
                    </span>
                  </td>
                  <td className="py-3 px-4 font-mono">
                    {p.user_group_id ? `组: ${p.user_group_name || p.user_group_id}` : `用户: ${p.username || p.user_id}`}
                  </td>
                  <td className="py-3 px-4 font-mono">
                    {p.asset_id ? `资产: ${p.asset_name || '#' + p.asset_id}` : `分组: ${p.asset_group}`}
                  </td>
                  <td className="py-3 px-4">
                    <div className="flex flex-wrap gap-1 text-[10px]">
                      {p.allow_ssh && <span className="px-1.5 py-0.5 rounded bg-indigo-50 text-indigo-700">SSH</span>}
                      {p.allow_sftp_upload && <span className="px-1.5 py-0.5 rounded bg-sky-50 text-sky-700">SFTP上传</span>}
                      {p.allow_sftp_download && <span className="px-1.5 py-0.5 rounded bg-emerald-50 text-emerald-700">SFTP下载</span>}
                      {p.allow_sftp_delete && <span className="px-1.5 py-0.5 rounded bg-rose-50 text-rose-700">SFTP删除</span>}
                      {p.force_block_danger && <span className="px-1.5 py-0.5 rounded bg-amber-50 text-amber-800">强阻断</span>}
                    </div>
                  </td>
                  <td className="py-3 px-4 text-[11px] text-slate-500">
                    <div className="flex items-center gap-1">
                      <Clock className="h-3 w-3" />
                      {p.expires_at ? `截止 ${formatDateTime(p.expires_at)}` : '长期有效'}
                    </div>
                  </td>
                  <td className="py-3 px-4 text-right">
                    <button
                      onClick={() => handleDelete(p.id)}
                      className="p-1.5 rounded-md text-slate-400 hover:text-rose-600 hover:bg-rose-50"
                    >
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
  )
}

export function AuthSecurityPanel() {
  const [cfg, setCfg] = useState<AuthSecuritySettings | null>(null)
  const [ldapBindPass, setLdapBindPass] = useState('')
  const [oidcSecret, setOidcSecret] = useState('')
  const [saving, setSaving] = useState(false)
  const [testingLDAP, setTestingLDAP] = useState(false)
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null)

  const load = useCallback(async () => {
    try {
      const res = await api.getAuthSecuritySettings()
      setCfg(res.settings)
    } catch {
      // ignore
    }
  }, [])

  useEffect(() => {
    load()
  }, [load])

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!cfg) return
    setSaving(true)
    setMsg(null)
    try {
      const res = await api.updateAuthSecuritySettings({
        require_mfa_all: cfg.require_mfa_all,
        require_mfa_gateway: cfg.require_mfa_gateway,
        ldap: { ...cfg.ldap, bind_password: ldapBindPass || undefined },
        oidc: { ...cfg.oidc, client_secret: oidcSecret || undefined },
      })
      setCfg(res.settings)
      setLdapBindPass('')
      setOidcSecret('')
      setMsg({ ok: true, text: '全局认证安全与 SSO 配置已加密保存并立即生效' })
    } catch (err) {
      setMsg({ ok: false, text: err instanceof Error ? err.message : '保存失败' })
    } finally {
      setSaving(false)
    }
  }

  const handleTestLDAP = async () => {
    setTestingLDAP(true)
    setMsg(null)
    try {
      const res = await api.testLDAP()
      setMsg({ ok: res.ok, text: res.ok ? 'LDAP 服务器连通与 BaseDN 校验成功' : res.error || 'LDAP 测试失败' })
    } catch (err) {
      setMsg({ ok: false, text: err instanceof Error ? err.message : 'LDAP 测试异常' })
    } finally {
      setTestingLDAP(false)
    }
  }

  if (!cfg) return <div className="py-10 text-center text-xs text-slate-400">正在加载认证配置...</div>

  return (
    <form onSubmit={handleSave} className="space-y-4">
      {msg && (
        <div
          className={`px-3.5 py-2.5 rounded-lg text-xs border ${
            msg.ok ? 'bg-emerald-50 border-emerald-200 text-emerald-800' : 'bg-rose-50 border-rose-200 text-rose-800'
          }`}
        >
          {msg.text}
        </div>
      )}

      {/* 全局 MFA 策略 */}
      <div className="bg-white rounded-xl border border-slate-200 p-4 space-y-2.5">
        <div className="text-xs font-semibold text-slate-900 flex items-center gap-1.5">
          <Shield className="h-4 w-4 text-indigo-600" />
          全局双因子认证 (TOTP MFA) 策略
        </div>
        <label className="flex items-center gap-2 text-xs text-slate-700 cursor-pointer">
          <input
            type="checkbox"
            checked={cfg.require_mfa_all}
            onChange={(e) => setCfg({ ...cfg, require_mfa_all: e.target.checked })}
            className="rounded border-slate-300 text-indigo-600"
          />
          引导全员账号在个人安全中心开启 TOTP 双因子认证
        </label>
        <label className="flex items-center gap-2 text-xs text-slate-700 cursor-pointer">
          <input
            type="checkbox"
            checked={cfg.require_mfa_gateway}
            onChange={(e) => setCfg({ ...cfg, require_mfa_gateway: e.target.checked })}
            className="rounded border-slate-300 text-indigo-600"
          />
          使用个人 SSH 公钥免密接入 `:2222` 网关时，对已绑定 MFA 的用户追加动态码二次核验
        </label>
      </div>

      {/* LDAP / AD */}
      <div className="bg-white rounded-xl border border-slate-200 p-4 space-y-3">
        <div className="flex items-center justify-between">
          <label className="inline-flex items-center gap-2 text-xs font-semibold text-slate-900 cursor-pointer">
            <input
              type="checkbox"
              checked={cfg.ldap.enabled}
              onChange={(e) => setCfg({ ...cfg, ldap: { ...cfg.ldap, enabled: e.target.checked } })}
              className="rounded border-slate-300 text-indigo-600"
            />
            启用 LDAP / Active Directory 企业域认证（防注入转义 + Web/:2222 双端通用）
          </label>
          <button
            type="button"
            onClick={handleTestLDAP}
            disabled={testingLDAP}
            className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg text-xs bg-slate-100 hover:bg-slate-200 text-slate-700"
          >
            <RefreshCw className={`h-3 w-3 ${testingLDAP ? 'animate-spin' : ''}`} />
            测试 LDAP 连通
          </button>
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
          <input
            value={cfg.ldap.url}
            onChange={(e) => setCfg({ ...cfg, ldap: { ...cfg.ldap, url: e.target.value } })}
            placeholder="LDAP URL，如 ldaps://ad.corp.internal:636"
            className="px-3 py-2 rounded-lg border border-slate-300 font-mono"
          />
          <input
            value={cfg.ldap.base_dn}
            onChange={(e) => setCfg({ ...cfg, ldap: { ...cfg.ldap, base_dn: e.target.value } })}
            placeholder="BaseDN，如 dc=corp,dc=internal"
            className="px-3 py-2 rounded-lg border border-slate-300 font-mono"
          />
          <input
            value={cfg.ldap.bind_dn}
            onChange={(e) => setCfg({ ...cfg, ldap: { ...cfg.ldap, bind_dn: e.target.value } })}
            placeholder="BindDN，如 cn=readonly,dc=corp,dc=internal"
            className="px-3 py-2 rounded-lg border border-slate-300 font-mono"
          />
          <input
            type="password"
            value={ldapBindPass}
            onChange={(e) => setLdapBindPass(e.target.value)}
            placeholder={cfg.ldap.has_bind_password ? 'Bind 密码（已加密保存，留空不变）' : 'Bind 密码'}
            className="px-3 py-2 rounded-lg border border-slate-300"
          />
          <input
            value={cfg.ldap.user_filter}
            onChange={(e) => setCfg({ ...cfg, ldap: { ...cfg.ldap, user_filter: e.target.value } })}
            placeholder="用户过滤器，如 (uid=%s) 或 (sAMAccountName=%s)"
            className="px-3 py-2 rounded-lg border border-slate-300 font-mono"
          />
          <input
            value={cfg.ldap.admin_group_dn}
            onChange={(e) => setCfg({ ...cfg, ldap: { ...cfg.ldap, admin_group_dn: e.target.value } })}
            placeholder="管理员组 DN（可选，命中自动授 admin）"
            className="px-3 py-2 rounded-lg border border-slate-300 font-mono"
          />
        </div>
      </div>

      {/* OIDC / OAuth2 */}
      <div className="bg-white rounded-xl border border-slate-200 p-4 space-y-3">
        <label className="inline-flex items-center gap-2 text-xs font-semibold text-slate-900 cursor-pointer">
          <input
            type="checkbox"
            checked={cfg.oidc.enabled}
            onChange={(e) => setCfg({ ...cfg, oidc: { ...cfg.oidc, enabled: e.target.checked } })}
            className="rounded border-slate-300 text-indigo-600"
          />
          <KeyRound className="h-3.5 w-3.5 text-emerald-600" />
          启用 OIDC / OAuth2 单点登录（支持飞书 / 钉钉 / Keycloak / GitLab）
        </label>
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
          <input
            value={cfg.oidc.provider_name}
            onChange={(e) => setCfg({ ...cfg, oidc: { ...cfg.oidc, provider_name: e.target.value } })}
            placeholder="登录页按钮展示名，如 企业飞书 SSO"
            className="px-3 py-2 rounded-lg border border-slate-300"
          />
          <input
            value={cfg.oidc.issuer_url}
            onChange={(e) => setCfg({ ...cfg, oidc: { ...cfg.oidc, issuer_url: e.target.value } })}
            placeholder="Issuer URL（自动发现 .well-known/openid-configuration）"
            className="px-3 py-2 rounded-lg border border-slate-300 font-mono"
          />
          <input
            value={cfg.oidc.client_id}
            onChange={(e) => setCfg({ ...cfg, oidc: { ...cfg.oidc, client_id: e.target.value } })}
            placeholder="Client ID"
            className="px-3 py-2 rounded-lg border border-slate-300 font-mono"
          />
          <input
            type="password"
            value={oidcSecret}
            onChange={(e) => setOidcSecret(e.target.value)}
            placeholder={cfg.oidc.has_client_secret ? 'Client Secret（已加密保存，留空不变）' : 'Client Secret'}
            className="px-3 py-2 rounded-lg border border-slate-300"
          />
          <input
            value={cfg.oidc.redirect_url}
            onChange={(e) => setCfg({ ...cfg, oidc: { ...cfg.oidc, redirect_url: e.target.value } })}
            placeholder="回调地址（留空自动拼接 /api/v1/auth/oidc/callback）"
            className="px-3 py-2 rounded-lg border border-slate-300 font-mono"
          />
          <input
            value={cfg.oidc.username_claim}
            onChange={(e) => setCfg({ ...cfg, oidc: { ...cfg.oidc, username_claim: e.target.value } })}
            placeholder="用户名 Claim（默认 preferred_username）"
            className="px-3 py-2 rounded-lg border border-slate-300 font-mono"
          />
        </div>
      </div>

      <div className="flex justify-end">
        <button
          type="submit"
          disabled={saving}
          className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg text-xs font-semibold bg-indigo-600 hover:bg-indigo-700 text-white disabled:opacity-50"
        >
          <CheckCircle2 className="h-4 w-4" />
          {saving ? '保存中...' : '保存认证与 SSO 配置'}
        </button>
      </div>
    </form>
  )
}
