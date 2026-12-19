import type {
  AccessPolicy,
  ActiveSSHSession,
  Agent,
  AgentsResponse,
  AuditEvent,
  AuthProvidersResponse,
  AuthSecuritySettings,
  BatchJob,
  BatchJobResult,
  CredentialRotationLog,
  DashboardStats,
  DBAsset,
  DBAuditLog,
  DBExecResult,
  DesktopAsset,
  DesktopSession,
  EngineStatus,
  EnrollInfo,
  GlobalSearchResult,
  K8sCluster,
  K8sPodSummary,
  NotifyChannel,
  NotifyChannelType,
  OperationLog,
  PaginatedResponse,
  PolicyVersion,
  RecordingSearchHit,
  RulesResponse,
  SearchIndexStatus,
  SFTPFileEntry,
  SIEMConfig,
  SIEMConfigResponse,
  SIEMSinkTestResult,
  SSHAsset,
  SSHAuthType,
  SSHCommandLog,
  SSHFileLog,
  SSHSession,
  SSHSettings,
  SSHSettingsResponse,
  SSHStats,
  SSHTestResult,
  StorageStatusResponse,
  TranscriptLine,
  TTYSession,
  User,
  UserGroup,
  UserSSHKey,
  WGACLRule,
  WGFlowLog,
  WGPeer,
  WGServerConfig,
} from './types'

const TOKEN_KEY = 'op_audit_token'

export function getStoredToken(): string | null {
  return localStorage.getItem(TOKEN_KEY)
}

export function setStoredToken(token: string | null) {
  if (token) {
    localStorage.setItem(TOKEN_KEY, token)
  } else {
    localStorage.removeItem(TOKEN_KEY)
  }
}

export class ApiError extends Error {
  status: number
  constructor(status: number, message: string) {
    super(message)
    this.status = status
  }
}

async function request<T>(url: string, init: RequestInit = {}): Promise<T> {
  const token = getStoredToken()
  const headers = new Headers(init.headers || {})
  if (token) {
    headers.set('Authorization', `Bearer ${token}`)
  }
  if (init.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json')
  }

  const res = await fetch(url, { ...init, headers })
  if (res.status === 401 && !url.includes('/auth/login')) {
    setStoredToken(null)
    window.dispatchEvent(new CustomEvent('ebpf-auth-expired'))
  }
  if (!res.ok) {
    let msg = `请求失败 (${res.status})`
    try {
      const data = await res.json()
      if (data?.error) msg = data.error
    } catch {
      // ignore parse failure
    }
    throw new ApiError(res.status, msg)
  }
  return res.json() as Promise<T>
}

function buildQuery(params: Record<string, string | number | boolean | undefined | null>): string {
  const qs = new URLSearchParams()
  Object.entries(params).forEach(([k, v]) => {
    if (v !== undefined && v !== null && v !== '') {
      qs.set(k, String(v))
    }
  })
  const str = qs.toString()
  return str ? `?${str}` : ''
}

export const api = {
  login: (username: string, password: string, totp_code?: string) =>
    request<{
      token?: string
      user?: User
      engine?: EngineStatus
      mfa_required?: boolean
      mfa_token?: string
      username?: string
      mfa_setup_required?: boolean
    }>('/api/v1/auth/login', {
      method: 'POST',
      body: JSON.stringify({ username, password, totp_code: totp_code || undefined }),
    }),

  authProviders: () => request<AuthProvidersResponse>('/api/v1/auth/providers'),

  verifyMFALogin: (mfa_token: string, code: string) =>
    request<{ token: string; user: User; engine: EngineStatus }>('/api/v1/auth/mfa/verify', {
      method: 'POST',
      body: JSON.stringify({ mfa_token, code }),
    }),

  exchangeSSOCode: (code: string) =>
    request<{
      token?: string
      user?: User
      engine?: EngineStatus
      mfa_required?: boolean
      mfa_token?: string
      username?: string
    }>('/api/v1/auth/sso/exchange', {
      method: 'POST',
      body: JSON.stringify({ code }),
    }),

  me: () => request<{ user: User; engine: EngineStatus }>('/api/v1/auth/me'),

  logout: () => request<{ ok: boolean }>('/api/v1/auth/logout', { method: 'POST' }),

  changePassword: (old_password: string, new_password: string) =>
    request<{ ok: boolean }>('/api/v1/auth/password', {
      method: 'POST',
      body: JSON.stringify({ old_password, new_password }),
    }),

  dashboardStats: () =>
    request<{ stats: DashboardStats; engine: EngineStatus }>('/api/v1/dashboard/stats'),

  listSessions: (params: Record<string, string | number | boolean | undefined>) =>
    request<PaginatedResponse<TTYSession>>(`/api/v1/sessions${buildQuery(params)}`),

  getSession: (id: number) =>
    request<{ session: TTYSession; events: AuditEvent[] }>(`/api/v1/sessions/${id}`),

  getSessionCastText: async (id: number): Promise<string> => {
    const token = getStoredToken()
    const res = await fetch(`/api/v1/sessions/${id}/cast`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    })
    if (!res.ok) {
      let msg = `读取录像失败 (${res.status})`
      try {
        const d = await res.json()
        if (d?.error) msg = d.error
      } catch {
        // ignore
      }
      throw new ApiError(res.status, msg)
    }
    return res.text()
  },

  downloadSessionCast: async (id: number, fileName: string): Promise<void> => {
    const token = getStoredToken()
    const res = await fetch(`/api/v1/sessions/${id}/cast?download=1`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    })
    if (!res.ok) throw new ApiError(res.status, '下载录像失败')
    const blob = await res.blob()
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = fileName
    a.click()
    URL.revokeObjectURL(url)
  },

  getSessionTranscript: (id: number) =>
    request<{ lines: TranscriptLine[] }>(`/api/v1/sessions/${id}/transcript`),

  deleteSession: (id: number) =>
    request<{ ok: boolean }>(`/api/v1/sessions/${id}`, { method: 'DELETE' }),

  resyncSessions: () =>
    request<{ added: number; updated: number }>('/api/v1/sessions/resync', { method: 'POST' }),

  listEvents: (params: Record<string, string | number | boolean | undefined>) =>
    request<PaginatedResponse<AuditEvent>>(`/api/v1/events${buildQuery(params)}`),

  exportEvents: async (
    params: Record<string, string | number | boolean | undefined>,
    format: 'csv' | 'json'
  ) => {
    const token = getStoredToken()
    const res = await fetch(`/api/v1/events/export${buildQuery({ ...params, format })}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    })
    if (!res.ok) throw new ApiError(res.status, '导出审计日志失败')
    const blob = await res.blob()
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `audit_events.${format}`
    a.click()
    URL.revokeObjectURL(url)
  },

  updateEventStatus: (id: number, status: string, note: string) =>
    request<{ event: AuditEvent }>(`/api/v1/events/${id}/status`, {
      method: 'PUT',
      body: JSON.stringify({ status, note }),
    }),

  getRules: () => request<RulesResponse>('/api/v1/rules'),

  updateRulesYAML: (raw_yaml: string, comment?: string) =>
    request<{ ok: boolean; policy_version: number; reloaded_in_kernel: boolean; warnings: string[] | null }>(
      '/api/v1/rules',
      {
        method: 'PUT',
        body: JSON.stringify({ raw_yaml, comment }),
      }
    ),

  reloadRules: () =>
    request<{ ok: boolean; reloaded_in_kernel: boolean }>('/api/v1/rules/reload', {
      method: 'POST',
    }),

  listPolicyVersions: () => request<{ items: PolicyVersion[] }>('/api/v1/policies/versions'),

  listAgents: (params?: Record<string, string | undefined>) =>
    request<AgentsResponse>(`/api/v1/agents${params ? buildQuery(params) : ''}`),

  getEnrollInfo: () => request<EnrollInfo>('/api/v1/agents/enroll'),

  rotateEnrollToken: () =>
    request<{ enroll_token: string }>('/api/v1/agents/enroll/rotate', { method: 'POST' }),

  updateAgent: (id: number, payload: { group_name?: string; disabled?: boolean }) =>
    request<{ agent: Agent }>(`/api/v1/agents/${id}`, {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),

  deleteAgent: (id: number) =>
    request<{ ok: boolean }>(`/api/v1/agents/${id}`, { method: 'DELETE' }),

  listUsers: () => request<{ items: User[] }>('/api/v1/users'),

  createUser: (payload: {
    username: string
    display_name: string
    password: string
    role: 'admin' | 'viewer'
    enabled: boolean
  }) =>
    request<{ user: User }>('/api/v1/users', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  updateUser: (
    id: number,
    payload: {
      display_name?: string
      role?: 'admin' | 'viewer'
      enabled?: boolean
      password?: string
    }
  ) =>
    request<{ user: User }>(`/api/v1/users/${id}`, {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),

  deleteUser: (id: number) =>
    request<{ ok: boolean }>(`/api/v1/users/${id}`, { method: 'DELETE' }),

  listOpLogs: (params: Record<string, string | number | boolean | undefined>) =>
    request<PaginatedResponse<OperationLog>>(`/api/v1/oplogs${buildQuery(params)}`),

  // ==================== WebSSH 堡垒机与 SSH 审计 API ====================

  sshStats: () => request<{ stats: SSHStats }>('/api/v1/ssh/stats'),

  listSSHAssets: (params?: { q?: string; group?: string }) =>
    request<{ items: SSHAsset[]; groups: string[] }>(
      `/api/v1/ssh/assets${params ? buildQuery(params) : ''}`
    ),

  createSSHAsset: (payload: {
    name: string
    host: string
    port: number
    group_name?: string
    agent_id?: string
    username: string
    auth_type: SSHAuthType
    secret?: string
    passphrase?: string
    use_agent_tunnel?: boolean
    allow_viewer: boolean
    block_dangerous: boolean
    description?: string
    tags?: string
  }) =>
    request<{ asset: SSHAsset }>('/api/v1/ssh/assets', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  updateSSHAsset: (
    id: number,
    payload: {
      name?: string
      host?: string
      port?: number
      group_name?: string
      agent_id?: string
      username?: string
      auth_type?: SSHAuthType
      secret?: string
      passphrase?: string
      use_agent_tunnel?: boolean
      allow_viewer?: boolean
      block_dangerous?: boolean
      description?: string
      tags?: string
    }
  ) =>
    request<{ asset: SSHAsset }>(`/api/v1/ssh/assets/${id}`, {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),

  deleteSSHAsset: (id: number) =>
    request<{ ok: boolean }>(`/api/v1/ssh/assets/${id}`, { method: 'DELETE' }),

  importAgentsToSSH: () =>
    request<{ added: number; skipped: number }>('/api/v1/ssh/assets/import-agents', {
      method: 'POST',
    }),

  testSSHAsset: (
    id: number,
    payload?: { username?: string; auth_type?: SSHAuthType; secret?: string; passphrase?: string }
  ) =>
    request<SSHTestResult>(`/api/v1/ssh/assets/${id}/test`, {
      method: 'POST',
      body: JSON.stringify(payload || {}),
    }),

  createSSHTicket: (payload: {
    mode?: 'ssh' | 'watch'
    asset_id?: number
    host?: string
    port?: number
    asset_name?: string
    username?: string
    auth_type?: 'password' | 'private_key'
    secret?: string
    passphrase?: string
    block_dangerous?: boolean
    cols?: number
    rows?: number
    watch_session_uid?: string
  }) =>
    request<{
      ticket: string
      asset_name?: string
      host?: string
      port?: number
      username?: string
    }>('/api/v1/ssh/tickets', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  listActiveSSHSessions: () =>
    request<{ items: ActiveSSHSession[] }>('/api/v1/ssh/sessions/active'),

  terminateSSHSession: (uid: string, reason?: string) =>
    request<{ ok: boolean }>(`/api/v1/ssh/sessions/${encodeURIComponent(uid)}/terminate`, {
      method: 'POST',
      body: JSON.stringify({ reason: reason || '' }),
    }),

  listSSHSessions: (params: Record<string, string | number | boolean | undefined>) =>
    request<PaginatedResponse<SSHSession>>(`/api/v1/ssh/sessions${buildQuery(params)}`),

  getSSHSession: (id: number) =>
    request<{ session: SSHSession; commands: SSHCommandLog[] }>(`/api/v1/ssh/sessions/${id}`),

  getSSHSessionCastText: async (id: number): Promise<string> => {
    const token = getStoredToken()
    const res = await fetch(`/api/v1/ssh/sessions/${id}/cast`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    })
    if (!res.ok) {
      let msg = `读取 SSH 录像失败 (${res.status})`
      try {
        const d = await res.json()
        if (d?.error) msg = d.error
      } catch {
        // ignore
      }
      throw new ApiError(res.status, msg)
    }
    return res.text()
  },

  downloadSSHSessionCast: async (id: number, fileName: string): Promise<void> => {
    const token = getStoredToken()
    const res = await fetch(`/api/v1/ssh/sessions/${id}/cast?download=1`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    })
    if (!res.ok) throw new ApiError(res.status, '下载 SSH 录像失败')
    const blob = await res.blob()
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = fileName
    a.click()
    URL.revokeObjectURL(url)
  },

  getSSHSessionTranscript: (id: number) =>
    request<{ lines: TranscriptLine[] }>(`/api/v1/ssh/sessions/${id}/transcript`),

  deleteSSHSession: (id: number) =>
    request<{ ok: boolean }>(`/api/v1/ssh/sessions/${id}`, { method: 'DELETE' }),

  listSSHCommands: (params: Record<string, string | number | boolean | undefined>) =>
    request<PaginatedResponse<SSHCommandLog>>(`/api/v1/ssh/commands${buildQuery(params)}`),

  exportSSHCommands: async (
    params: Record<string, string | number | boolean | undefined>,
    format: 'csv' | 'json'
  ) => {
    const token = getStoredToken()
    const res = await fetch(`/api/v1/ssh/commands/export${buildQuery({ ...params, format })}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    })
    if (!res.ok) throw new ApiError(res.status, '导出 SSH 命令审计记录失败')
    const blob = await res.blob()
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `ssh_commands.${format}`
    a.click()
    URL.revokeObjectURL(url)
  },

  // ==================== SFTP 文件管理、水印设置与告警通知 API ====================

  getSSHSettings: () => request<SSHSettingsResponse>('/api/v1/ssh/settings'),

  updateSSHSettings: (payload: SSHSettings) =>
    request<{ settings: SSHSettings }>('/api/v1/ssh/settings', {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),

  sftpList: (sessionUid: string, path?: string) =>
    request<{ path: string; items: SFTPFileEntry[] }>(
      `/api/v1/ssh/sftp/${encodeURIComponent(sessionUid)}/list${buildQuery({ path })}`
    ),

  sftpUpload: async (sessionUid: string, dir: string, file: File) => {
    const token = getStoredToken()
    const fd = new FormData()
    fd.append('dir', dir)
    fd.append('file', file)
    const res = await fetch(
      `/api/v1/ssh/sftp/${encodeURIComponent(sessionUid)}/upload${buildQuery({ dir })}`,
      {
        method: 'POST',
        headers: token ? { Authorization: `Bearer ${token}` } : {},
        body: fd,
      }
    )
    if (!res.ok) {
      let msg = `上传失败 (${res.status})`
      try {
        const d = await res.json()
        if (d?.error) msg = d.error
      } catch {
        // ignore
      }
      throw new ApiError(res.status, msg)
    }
    return res.json() as Promise<{ ok: boolean; path: string; size: number; sha256: string }>
  },

  sftpDownload: async (sessionUid: string, filePath: string, fileName: string) => {
    const token = getStoredToken()
    const res = await fetch(
      `/api/v1/ssh/sftp/${encodeURIComponent(sessionUid)}/download${buildQuery({ path: filePath })}`,
      {
        headers: token ? { Authorization: `Bearer ${token}` } : {},
      }
    )
    if (!res.ok) {
      let msg = `下载失败 (${res.status})`
      try {
        const d = await res.json()
        if (d?.error) msg = d.error
      } catch {
        // ignore
      }
      throw new ApiError(res.status, msg)
    }
    const blob = await res.blob()
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = fileName
    a.click()
    URL.revokeObjectURL(url)
  },

  sftpMkdir: (sessionUid: string, path: string) =>
    request<{ ok: boolean }>(`/api/v1/ssh/sftp/${encodeURIComponent(sessionUid)}/mkdir`, {
      method: 'POST',
      body: JSON.stringify({ path }),
    }),

  sftpRemove: (sessionUid: string, path: string) =>
    request<{ ok: boolean }>(
      `/api/v1/ssh/sftp/${encodeURIComponent(sessionUid)}/remove${buildQuery({ path })}`,
      { method: 'DELETE' }
    ),

  sftpRename: (sessionUid: string, old_path: string, new_path: string) =>
    request<{ ok: boolean }>(`/api/v1/ssh/sftp/${encodeURIComponent(sessionUid)}/rename`, {
      method: 'POST',
      body: JSON.stringify({ old_path, new_path }),
    }),

  listSSHFiles: (params: Record<string, string | number | boolean | undefined>) =>
    request<PaginatedResponse<SSHFileLog>>(`/api/v1/ssh/files${buildQuery(params)}`),

  exportSSHFiles: async (params: Record<string, string | number | boolean | undefined>) => {
    const token = getStoredToken()
    const res = await fetch(`/api/v1/ssh/files/export${buildQuery(params)}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    })
    if (!res.ok) throw new ApiError(res.status, '导出 SFTP 审计日志失败')
    const blob = await res.blob()
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = 'ssh_files.csv'
    a.click()
    URL.revokeObjectURL(url)
  },

  listNotifyChannels: () => request<{ items: NotifyChannel[] }>('/api/v1/notify/channels'),

  createNotifyChannel: (payload: {
    name: string
    type: NotifyChannelType
    webhook_url: string
    secret?: string
    enabled: boolean
    min_severity: string
    event_types: string
  }) =>
    request<{ channel: NotifyChannel }>('/api/v1/notify/channels', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  updateNotifyChannel: (
    id: number,
    payload: {
      name?: string
      type?: NotifyChannelType
      webhook_url?: string
      secret?: string
      clear_secret?: boolean
      enabled?: boolean
      min_severity?: string
      event_types?: string
    }
  ) =>
    request<{ channel: NotifyChannel }>(`/api/v1/notify/channels/${id}`, {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),

  deleteNotifyChannel: (id: number) =>
    request<{ ok: boolean }>(`/api/v1/notify/channels/${id}`, { method: 'DELETE' }),

  testNotifyChannel: (id: number) =>
    request<{ ok: boolean; error?: string }>(`/api/v1/notify/channels/${id}/test`, {
      method: 'POST',
    }),

  // ==================== 数据库与录像对象存储 (SQLite/MySQL + S3/MinIO) API ====================

  getStorageStatus: () => request<StorageStatusResponse>('/api/v1/storage/status'),

  testStorage: () =>
    request<{
      ok: boolean
      db_ok: boolean
      db_error?: string
      s3_enabled: boolean
      s3_ok: boolean
      s3_error?: string
    }>('/api/v1/storage/test', { method: 'POST' }),

  archivePendingRecordings: () =>
    request<{ ok: boolean; tty_queued: number; ssh_queued: number }>('/api/v1/storage/archive-pending', {
      method: 'POST',
    }),

  // ==================== Phase 2: MFA、SSH 公钥、SSO 与细粒度 RBAC API ====================

  mfaSetup: () =>
    request<{ secret: string; otpauth_uri: string; qr_data_url: string }>('/api/v1/profile/mfa/setup', {
      method: 'POST',
    }),

  mfaEnable: (code: string) =>
    request<{ ok: boolean; recovery_codes: string[] }>('/api/v1/profile/mfa/enable', {
      method: 'POST',
      body: JSON.stringify({ code }),
    }),

  mfaDisable: (payload: { password?: string; code?: string }) =>
    request<{ ok: boolean }>('/api/v1/profile/mfa/disable', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  adminResetUserMFA: (userId: number) =>
    request<{ ok: boolean }>(`/api/v1/users/${userId}/mfa/reset`, { method: 'POST' }),

  listUserSSHKeys: (all = false) =>
    request<{ items: UserSSHKey[] }>(`/api/v1/profile/ssh-keys${all ? '?all=1' : ''}`),

  createUserSSHKey: (name: string, public_key: string) =>
    request<{ key: UserSSHKey }>('/api/v1/profile/ssh-keys', {
      method: 'POST',
      body: JSON.stringify({ name, public_key }),
    }),

  deleteUserSSHKey: (id: number) =>
    request<{ ok: boolean }>(`/api/v1/profile/ssh-keys/${id}`, { method: 'DELETE' }),

  getAuthSecuritySettings: () =>
    request<{ settings: AuthSecuritySettings }>('/api/v1/auth/security-settings'),

  updateAuthSecuritySettings: (payload: Record<string, unknown>) =>
    request<{ settings: AuthSecuritySettings }>('/api/v1/auth/security-settings', {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),

  testLDAP: () => request<{ ok: boolean; error?: string }>('/api/v1/auth/sso/ldap/test', { method: 'POST' }),

  listUserGroups: () => request<{ items: UserGroup[] }>('/api/v1/rbac/groups'),

  createUserGroup: (payload: { name: string; description?: string; member_ids: number[] }) =>
    request<{ group: UserGroup }>('/api/v1/rbac/groups', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  updateUserGroup: (id: number, payload: { name?: string; description?: string; member_ids?: number[] }) =>
    request<{ group: UserGroup }>(`/api/v1/rbac/groups/${id}`, {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),

  deleteUserGroup: (id: number) =>
    request<{ ok: boolean }>(`/api/v1/rbac/groups/${id}`, { method: 'DELETE' }),

  listAccessPolicies: () => request<{ items: AccessPolicy[] }>('/api/v1/rbac/policies'),

  createAccessPolicy: (payload: Record<string, unknown>) =>
    request<{ policy: AccessPolicy }>('/api/v1/rbac/policies', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  updateAccessPolicy: (id: number, payload: Record<string, unknown>) =>
    request<{ policy: AccessPolicy }>(`/api/v1/rbac/policies/${id}`, {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),

  deleteAccessPolicy: (id: number) =>
    request<{ ok: boolean }>(`/api/v1/rbac/policies/${id}`, { method: 'DELETE' }),

  // ==================== Phase 3: DB/K8s/RDP-VNC 多协议与批量运维/改密 API ====================

  listDBAssets: () => request<{ items: DBAsset[] }>('/api/v1/db/assets'),
  createDBAsset: (payload: Record<string, unknown>) =>
    request<{ asset: DBAsset }>('/api/v1/db/assets', { method: 'POST', body: JSON.stringify(payload) }),
  deleteDBAsset: (id: number) => request<{ ok: boolean }>(`/api/v1/db/assets/${id}`, { method: 'DELETE' }),
  executeDBStatement: (id: number, statement: string) =>
    request<{ result: DBExecResult; risk_level: string; action: string }>(`/api/v1/db/assets/${id}/execute`, {
      method: 'POST',
      body: JSON.stringify({ statement }),
    }),
  listDBAuditLogs: (params?: Record<string, string | number | undefined>) =>
    request<PaginatedResponse<DBAuditLog>>(`/api/v1/db/audit${params ? buildQuery(params) : ''}`),

  listK8sClusters: () => request<{ items: K8sCluster[] }>('/api/v1/k8s/clusters'),
  createK8sCluster: (payload: Record<string, unknown>) =>
    request<{ cluster: K8sCluster }>('/api/v1/k8s/clusters', { method: 'POST', body: JSON.stringify(payload) }),
  deleteK8sCluster: (id: number) => request<{ ok: boolean }>(`/api/v1/k8s/clusters/${id}`, { method: 'DELETE' }),
  listK8sNamespaces: (id: number) => request<{ items: string[] }>(`/api/v1/k8s/clusters/${id}/namespaces`),
  listK8sPods: (id: number, namespace: string) =>
    request<{ items: K8sPodSummary[]; namespace: string }>(
      `/api/v1/k8s/clusters/${id}/pods${buildQuery({ namespace })}`
    ),
  createK8sTicket: (payload: Record<string, unknown>) =>
    request<{ ticket: string }>('/api/v1/k8s/tickets', { method: 'POST', body: JSON.stringify(payload) }),

  listDesktopAssets: () =>
    request<{ items: DesktopAsset[]; default_guacd_addr: string }>('/api/v1/desktop/assets'),
  createDesktopAsset: (payload: Record<string, unknown>) =>
    request<{ asset: DesktopAsset }>('/api/v1/desktop/assets', { method: 'POST', body: JSON.stringify(payload) }),
  deleteDesktopAsset: (id: number) =>
    request<{ ok: boolean }>(`/api/v1/desktop/assets/${id}`, { method: 'DELETE' }),
  createDesktopTicket: (asset_id: number, width = 1280, height = 800) =>
    request<{ ticket: string; protocol: string }>('/api/v1/desktop/tickets', {
      method: 'POST',
      body: JSON.stringify({ asset_id, width, height }),
    }),
  listDesktopSessions: () => request<{ items: DesktopSession[] }>('/api/v1/desktop/sessions'),
  downloadDesktopRecording: async (id: number, name: string) => {
    const token = getStoredToken()
    const res = await fetch(`/api/v1/desktop/sessions/${id}/recording`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    })
    if (!res.ok) throw new ApiError(res.status, '下载桌面录屏失败')
    const blob = await res.blob()
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = name
    a.click()
    URL.revokeObjectURL(url)
  },

  listBatchJobs: () => request<{ items: BatchJob[] }>('/api/v1/ops/batch'),
  getBatchJob: (id: number) => request<{ job: BatchJob; results: BatchJobResult[] }>(`/api/v1/ops/batch/${id}`),
  createBatchJob: (payload: { name?: string; job_type: 'command' | 'script'; content: string; asset_ids: number[] }) =>
    request<{ job: BatchJob; results?: BatchJobResult[] }>('/api/v1/ops/batch?sync=1', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  rotateSSHAsset: (id: number, rotation_type: 'password' | 'ssh_key') =>
    request<{ ok: boolean; log: CredentialRotationLog }>(`/api/v1/ssh/assets/${id}/rotate`, {
      method: 'POST',
      body: JSON.stringify({ rotation_type }),
    }),
  listRotationLogs: () => request<{ items: CredentialRotationLog[] }>('/api/v1/ops/rotations'),

  // ==================== Phase 4: WireGuard 零信任 VPN API ====================

  getWGStatus: () =>
    request<{
      config: WGServerConfig
      total_peers: number
      online_peers: number
      acl_count: number
      server_os?: string
      firewall_backend?: string
    }>('/api/v1/vpn/wg/status'),
  updateWGConfig: (payload: Record<string, unknown>) =>
    request<{ config: WGServerConfig; kernel_synced: boolean; message: string }>('/api/v1/vpn/wg/config', {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),
  syncWGKernel: () =>
    request<{ ok: boolean; kernel_synced: boolean; message: string }>('/api/v1/vpn/wg/sync', { method: 'POST' }),
  exportWGServerConf: () =>
    request<{
      wg_conf: string
      nft_rules: string
      pf_rules: string
      server_os: string
      firewall_backend: string
    }>('/api/v1/vpn/wg/export-server-conf'),

  listWGPeers: () => request<{ items: WGPeer[] }>('/api/v1/vpn/wg/peers'),
  createWGPeer: (payload: { device_name: string; user_id?: number; expires_at?: string }) =>
    request<{ peer: WGPeer; client_conf: string; qr_data_url: string }>('/api/v1/vpn/wg/peers', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  toggleWGPeer: (id: number, enabled: boolean) =>
    request<{ peer: WGPeer }>(`/api/v1/vpn/wg/peers/${id}/toggle`, {
      method: 'PUT',
      body: JSON.stringify({ enabled }),
    }),
  deleteWGPeer: (id: number) => request<{ ok: boolean }>(`/api/v1/vpn/wg/peers/${id}`, { method: 'DELETE' }),

  listWGACLRules: () => request<{ items: WGACLRule[] }>('/api/v1/vpn/wg/acl'),
  createWGACLRule: (payload: Record<string, unknown>) =>
    request<{ rule: WGACLRule }>('/api/v1/vpn/wg/acl', { method: 'POST', body: JSON.stringify(payload) }),
  deleteWGACLRule: (id: number) => request<{ ok: boolean }>(`/api/v1/vpn/wg/acl/${id}`, { method: 'DELETE' }),
  checkWGACL: (payload: { vpn_ip: string; dst_ip: string; dst_port: number; protocol: string }) =>
    request<{ action: string; matched_rule: string; peer: string }>('/api/v1/vpn/wg/acl/check', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  listWGFlows: (params?: Record<string, string | number | undefined>) =>
    request<PaginatedResponse<WGFlowLog>>(`/api/v1/vpn/wg/flows${params ? buildQuery(params) : ''}`),

  // ==================== 全文检索与跨录像搜屏 (SQLite FTS5 trigram / MySQL ngram) ====================

  globalSearch: (params: Record<string, string | number | undefined>) =>
    request<GlobalSearchResult>(`/api/v1/search/global${buildQuery(params)}`),
  searchRecordings: (params: Record<string, string | number | undefined>) =>
    request<{
      items: RecordingSearchHit[]
      total: number
      page: number
      page_size: number
      engine: string
      took_ms: number
    }>(`/api/v1/search/recordings${buildQuery(params)}`),
  getSearchIndexStatus: () =>
    request<{ status: SearchIndexStatus; queue_pending: number; backfill_running: boolean }>('/api/v1/search/status'),
  backfillSearchIndex: (force = false) =>
    request<{
      ok: boolean
      indexed_tty: number
      indexed_ssh: number
      chunks_written: number
      failed: number
      status: SearchIndexStatus
    }>('/api/v1/search/backfill', {
      method: 'POST',
      body: JSON.stringify({ force }),
    }),
  rebuildSearchIndex: (force_recordings = false) =>
    request<{
      ok: boolean
      engine: string
      indexed_tty: number
      indexed_ssh: number
      chunks_written: number
      failed: number
      status: SearchIndexStatus
    }>('/api/v1/search/rebuild', {
      method: 'POST',
      body: JSON.stringify({ force_recordings }),
    }),

  // ==================== SIEM 实时外发 (Syslog CEF / Splunk HEC / Datadog) & Prometheus ====================

  getSIEMConfig: () => request<SIEMConfigResponse>('/api/v1/siem/config'),

  updateSIEMConfig: (payload: {
    syslog?: SIEMConfig['syslog']
    splunk?: Partial<SIEMConfig['splunk']> & { token?: string; clear_token?: boolean }
    datadog?: Partial<SIEMConfig['datadog']> & { api_key?: string; clear_api_key?: boolean }
  }) =>
    request<{ config: SIEMConfig }>('/api/v1/siem/config', {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),

  testSIEM: () =>
    request<{ results: Record<string, SIEMSinkTestResult> }>('/api/v1/siem/test', {
      method: 'POST',
    }),
}
