import React, { useEffect, useState } from 'react'
import { Activity, Edit3, KeyRound, Lock, Plus, Shield, ShieldOff, Trash2, UserCheck, Users, X } from 'lucide-react'
import { api } from '../api'
import { useAuth } from '../context/AuthContext'
import { AccessPoliciesPanel, AuthSecurityPanel, SIEMObservabilityPanel, UserGroupsPanel } from '../components/GovernancePanels'
import type { User, UserRole } from '../types'
import { formatDateTime } from '../utils/format'

type GovTab = 'users' | 'groups' | 'policies' | 'auth' | 'siem'

export function UsersPage() {
  const { user: currentUser } = useAuth()
  const [activeTab, setActiveTab] = useState<GovTab>('users')
  const [users, setUsers] = useState<User[]>([])
  const [loading, setLoading] = useState(true)

  const [modalOpen, setModalOpen] = useState(false)
  const [editing, setEditing] = useState<User | null>(null)
  const [username, setUsername] = useState('')
  const [displayName, setDisplayName] = useState('')
  const [role, setRole] = useState<UserRole>('viewer')
  const [enabled, setEnabled] = useState(true)
  const [password, setPassword] = useState('')
  const [errMsg, setErrMsg] = useState('')
  const [saving, setSaving] = useState(false)

  const load = async () => {
    setLoading(true)
    try {
      const res = await api.listUsers()
      setUsers(res.items || [])
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    load()
  }, [])

  const openCreate = () => {
    setEditing(null)
    setUsername('')
    setDisplayName('')
    setRole('viewer')
    setEnabled(true)
    setPassword('')
    setErrMsg('')
    setModalOpen(true)
  }

  const openEdit = (u: User) => {
    setEditing(u)
    setUsername(u.username)
    setDisplayName(u.display_name)
    setRole(u.role)
    setEnabled(u.enabled)
    setPassword('')
    setErrMsg('')
    setModalOpen(true)
  }

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    setErrMsg('')
    setSaving(true)
    try {
      if (editing) {
        await api.updateUser(editing.id, {
          display_name: displayName,
          role,
          enabled,
          password: password || undefined,
        })
      } else {
        await api.createUser({
          username,
          display_name: displayName || username,
          password,
          role,
          enabled,
        })
      }
      setModalOpen(false)
      load()
    } catch (err) {
      setErrMsg(err instanceof Error ? err.message : '操作失败')
    } finally {
      setSaving(false)
    }
  }

  const handleDelete = async (u: User) => {
    if (!confirm(`确定删除账号 "${u.username}" 吗？`)) return
    try {
      await api.deleteUser(u.id)
      load()
    } catch (err) {
      alert(err instanceof Error ? err.message : '删除失败')
    }
  }

  const handleResetMFA = async (u: User) => {
    if (!confirm(`确定应急重置账号 "${u.username}" 的双因子认证 (MFA)？`)) return
    try {
      await api.adminResetUserMFA(u.id)
      load()
    } catch (err) {
      alert(err instanceof Error ? err.message : '重置失败')
    }
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold text-slate-900">账号、细粒度授权与认证安全治理</h1>
          <p className="text-xs text-slate-500 mt-0.5">
            管理分级账号、用户组、带有效期的细粒度资产授权规则（SSH/SFTP 动作分离）以及 TOTP MFA / LDAP / OIDC 单点登录
          </p>
        </div>
        {activeTab === 'users' && (
          <button
            onClick={openCreate}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-semibold bg-indigo-600 hover:bg-indigo-700 text-white shadow-sm"
          >
            <Plus className="h-4 w-4" />
            新建账号
          </button>
        )}
      </div>

      {/* 子标签导航 */}
      <div className="bg-white rounded-xl border border-slate-200 p-1.5 flex flex-wrap gap-1.5">
        <button
          onClick={() => setActiveTab('users')}
          className={`inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-semibold ${
            activeTab === 'users' ? 'bg-indigo-600 text-white' : 'text-slate-600 hover:bg-slate-100'
          }`}
        >
          <UserCheck className="h-3.5 w-3.5" />
          账号列表 ({users.length})
        </button>
        <button
          onClick={() => setActiveTab('groups')}
          className={`inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-semibold ${
            activeTab === 'groups' ? 'bg-indigo-600 text-white' : 'text-slate-600 hover:bg-slate-100'
          }`}
        >
          <Users className="h-3.5 w-3.5" />
          用户组管理
        </button>
        <button
          onClick={() => setActiveTab('policies')}
          className={`inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-semibold ${
            activeTab === 'policies' ? 'bg-indigo-600 text-white' : 'text-slate-600 hover:bg-slate-100'
          }`}
        >
          <Lock className="h-3.5 w-3.5" />
          细粒度资产授权规则
        </button>
        <button
          onClick={() => setActiveTab('auth')}
          className={`inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-semibold ${
            activeTab === 'auth' ? 'bg-indigo-600 text-white' : 'text-slate-600 hover:bg-slate-100'
          }`}
        >
          <KeyRound className="h-3.5 w-3.5" />
          MFA / LDAP / OIDC 认证配置
        </button>
        <button
          onClick={() => setActiveTab('siem')}
          className={`inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-semibold ${
            activeTab === 'siem' ? 'bg-indigo-600 text-white' : 'text-slate-600 hover:bg-slate-100'
          }`}
        >
          <Activity className="h-3.5 w-3.5" />
          SIEM 与 Prometheus 集成
        </button>
      </div>

      {activeTab === 'groups' && <UserGroupsPanel users={users} />}
      {activeTab === 'policies' && <AccessPoliciesPanel users={users} />}
      {activeTab === 'auth' && <AuthSecurityPanel />}
      {activeTab === 'siem' && <SIEMObservabilityPanel />}

      {activeTab === 'users' && (
        <>

      {/* Role Description Strip */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        <div className="bg-white rounded-xl border border-amber-200 p-4 flex items-start gap-3">
          <div className="h-9 w-9 rounded-lg bg-amber-50 text-amber-600 flex items-center justify-center shrink-0">
            <Shield className="h-5 w-5" />
          </div>
          <div className="text-xs">
            <div className="font-semibold text-slate-900">管理员 (admin)</div>
            <div className="text-slate-500 mt-0.5">
              全量管理权限：策略热更新、事件处置与备注、录像删除/同步、账号分级管理及全局操作审计查看。
            </div>
          </div>
        </div>
        <div className="bg-white rounded-xl border border-emerald-200 p-4 flex items-start gap-3">
          <div className="h-9 w-9 rounded-lg bg-emerald-50 text-emerald-600 flex items-center justify-center shrink-0">
            <UserCheck className="h-5 w-5" />
          </div>
          <div className="text-xs">
            <div className="font-semibold text-slate-900">普通查看用户 (viewer)</div>
            <div className="text-slate-500 mt-0.5">
              只读审计权限：可查看安全总览、在线回放与下载终端录像、检索导出审计日志、只读查看规则；所有写操作均在后端严格拒绝 (403)。
            </div>
          </div>
        </div>
      </div>

      {/* Users Table */}
      <div className="bg-white rounded-xl border border-slate-200 shadow-sm overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="bg-slate-50 text-[11px] uppercase text-slate-500 border-b border-slate-200">
                <th className="py-3 px-4 font-semibold">ID</th>
                <th className="py-3 px-4 font-semibold">用户名 / 显示名</th>
                <th className="py-3 px-4 font-semibold">角色级别</th>
                <th className="py-3 px-4 font-semibold">状态</th>
                <th className="py-3 px-4 font-semibold">最近登录</th>
                <th className="py-3 px-4 font-semibold">创建时间</th>
                <th className="py-3 px-4 font-semibold text-right">操作</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {loading && users.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-10 text-center text-slate-400">
                    正在加载账号列表...
                  </td>
                </tr>
              ) : (
                users.map((u) => (
                  <tr key={u.id} className="hover:bg-slate-50/80">
                    <td className="py-3 px-4 font-mono text-slate-500">#{u.id}</td>
                    <td className="py-3 px-4">
                      <div className="font-semibold text-slate-900 flex flex-wrap items-center gap-1">
                        <span>{u.username}</span>
                        {u.id === currentUser?.id && (
                          <span className="px-1.5 py-0.5 rounded bg-indigo-50 text-indigo-700 text-[10px]">
                            当前登录
                          </span>
                        )}
                        {u.mfa_enabled && (
                          <span className="px-1.5 py-0.5 rounded bg-emerald-50 text-emerald-700 border border-emerald-200 text-[10px]">
                            MFA
                          </span>
                        )}
                        {u.auth_source && u.auth_source !== 'local' && (
                          <span className="px-1.5 py-0.5 rounded bg-sky-50 text-sky-700 border border-sky-200 text-[10px] uppercase">
                            {u.auth_source}
                          </span>
                        )}
                      </div>
                      <div className="text-slate-500">{u.display_name}</div>
                    </td>
                    <td className="py-3 px-4">
                      <span
                        className={`px-2 py-0.5 rounded text-[11px] font-semibold ${
                          u.role === 'admin'
                            ? 'bg-amber-50 text-amber-800 border border-amber-200'
                            : 'bg-emerald-50 text-emerald-700 border border-emerald-200'
                        }`}
                      >
                        {u.role === 'admin' ? '管理员 (admin)' : '普通查看 (viewer)'}
                      </span>
                    </td>
                    <td className="py-3 px-4">
                      {u.enabled ? (
                        <span className="px-2 py-0.5 rounded-full bg-emerald-50 text-emerald-700 border border-emerald-200 text-[11px] font-medium">
                          启用
                        </span>
                      ) : (
                        <span className="px-2 py-0.5 rounded-full bg-rose-50 text-rose-700 border border-rose-200 text-[11px] font-medium">
                          已禁用
                        </span>
                      )}
                    </td>
                    <td className="py-3 px-4 font-mono text-slate-600">
                      <div>{formatDateTime(u.last_login_at)}</div>
                      {u.last_login_ip && <div className="text-[11px] text-slate-400">{u.last_login_ip}</div>}
                    </td>
                    <td className="py-3 px-4 font-mono text-slate-500">{formatDateTime(u.created_at)}</td>
                    <td className="py-3 px-4 text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-1.5">
                        <button
                          onClick={() => openEdit(u)}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md border border-slate-200 hover:bg-slate-100 text-slate-700 font-medium"
                        >
                          <Edit3 className="h-3 w-3" />
                          编辑
                        </button>
                        {u.mfa_enabled && (
                          <button
                            onClick={() => handleResetMFA(u)}
                            className="p-1.5 rounded-md border border-slate-200 hover:bg-amber-50 hover:border-amber-200 text-slate-500 hover:text-amber-700"
                            title="管理员应急重置 MFA"
                          >
                            <ShieldOff className="h-3.5 w-3.5" />
                          </button>
                        )}
                        {u.id !== currentUser?.id && (
                          <button
                            onClick={() => handleDelete(u)}
                            className="p-1.5 rounded-md border border-slate-200 hover:bg-rose-50 hover:border-rose-200 text-slate-500 hover:text-rose-600"
                            title="删除账号"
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
      </div>

      {/* Create / Edit Modal */}
      {modalOpen && (
        <div className="fixed inset-0 z-50 bg-slate-900/60 flex items-center justify-center p-4">
          <div className="bg-white rounded-xl shadow-2xl w-full max-w-md border border-slate-200 overflow-hidden">
            <div className="px-5 py-4 border-b border-slate-200 flex items-center justify-between">
              <h3 className="text-base font-semibold text-slate-900">
                {editing ? `编辑账号：${editing.username}` : '新建分级账号'}
              </h3>
              <button onClick={() => setModalOpen(false)} className="text-slate-400 hover:text-slate-600">
                <X className="h-5 w-5" />
              </button>
            </div>
            <form onSubmit={handleSubmit} className="p-5 space-y-4">
              {errMsg && (
                <div className="p-3 rounded-lg bg-rose-50 border border-rose-200 text-xs text-rose-700">
                  {errMsg}
                </div>
              )}

              {!editing && (
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">用户名</label>
                  <input
                    type="text"
                    required
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                    placeholder="如 auditor01"
                    className="w-full px-3 py-2 rounded-lg border border-slate-300 text-sm focus:outline-none focus:ring-2 focus:ring-indigo-500"
                  />
                </div>
              )}

              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">显示名称</label>
                <input
                  type="text"
                  value={displayName}
                  onChange={(e) => setDisplayName(e.target.value)}
                  placeholder="如 安全审计员张三"
                  className="w-full px-3 py-2 rounded-lg border border-slate-300 text-sm focus:outline-none focus:ring-2 focus:ring-indigo-500"
                />
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">账号角色分级</label>
                <select
                  value={role}
                  onChange={(e) => setRole(e.target.value as UserRole)}
                  className="w-full px-3 py-2 rounded-lg border border-slate-300 text-sm bg-white"
                >
                  <option value="viewer">普通查看用户 (viewer · 只读录像与审计检索)</option>
                  <option value="admin">系统管理员 (admin · 全量配置与管理)</option>
                </select>
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">
                  {editing ? '重置密码（留空则不修改）' : '初始密码（至少 6 位）'}
                </label>
                <input
                  type="password"
                  required={!editing}
                  minLength={editing ? 0 : 6}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  className="w-full px-3 py-2 rounded-lg border border-slate-300 text-sm focus:outline-none focus:ring-2 focus:ring-indigo-500"
                />
              </div>

              <label className="flex items-center gap-2 text-xs font-medium text-slate-700 cursor-pointer">
                <input
                  type="checkbox"
                  checked={enabled}
                  onChange={(e) => setEnabled(e.target.checked)}
                  className="rounded border-slate-300 text-indigo-600"
                />
                启用该账号（禁用后将立即使已有登录令牌失效）
              </label>

              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setModalOpen(false)}
                  className="px-4 py-2 rounded-lg text-sm font-medium text-slate-700 hover:bg-slate-100"
                >
                  取消
                </button>
                <button
                  type="submit"
                  disabled={saving}
                  className="px-4 py-2 rounded-lg text-sm font-medium bg-indigo-600 hover:bg-indigo-700 text-white disabled:opacity-50"
                >
                  {saving ? '提交中...' : '保存'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
        </>
      )}
    </div>
  )
}
