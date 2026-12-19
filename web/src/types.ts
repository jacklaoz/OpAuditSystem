export type UserRole = 'admin' | 'viewer'

export interface User {
  id: number
  username: string
  display_name: string
  role: UserRole
  auth_source?: 'local' | 'ldap' | 'oidc' | string
  enabled: boolean
  mfa_enabled?: boolean
  last_login_at: string | null
  last_login_ip: string
  created_at: string
  updated_at: string
}

export interface Agent {
  id: number
  agent_id: string
  hostname: string
  ip: string
  group_name: string
  os_info: string
  kernel_version: string
  arch: string
  agent_version: string
  lsm_mode: string
  lsm_exec_active: boolean
  lsm_vfs_active: boolean
  lsm_scope: string
  attached_hooks: string
  recording_enabled: boolean
  rules_version: number
  rules_error: string
  active_sessions: number
  pending_spool: number
  status: 'online' | 'offline' | 'disabled'
  last_heartbeat_at: string | null
  registered_at: string
  created_at: string
}

export interface AgentsResponse {
  items: Agent[]
  desired_rules_version: number
  groups: string[]
  summary: {
    total: number
    online: number
    offline: number
    disabled: number
    lsm_active: number
    synced: number
  }
}

export interface EnrollInfo {
  enroll_token: string
  server_url: string
  install_cmd: string
}

export interface PolicyVersion {
  id: number
  version: number
  sha256: string
  comment: string
  created_by: string
  created_at: string
}

export interface EngineStatus {
  agent_attached: boolean
  web_only: boolean
  lsm_mode: string
  lsm_exec_active: boolean
  lsm_vfs_active: boolean
  lsm_scope: string
  attached_hooks: string[] | null
  recording_enabled: boolean
  kernel_lsm_active: string
  hostname: string
  server_os?: string
  server_arch?: string
  firewall_backend?: string
  started_at: string
}

export interface TTYSession {
  id: number
  session_uid: string
  agent_id: string
  hostname: string
  host_ip: string
  session_key: string
  mnt_ns_inum: number
  tty_name: string
  login_uid: number
  username: string
  file_name: string
  file_path: string
  file_size: number
  storage_backend?: 'local' | 's3'
  storage_key?: string
  uploaded: boolean
  status: 'active' | 'archived' | 'missing'
  started_at: string
  ended_at: string | null
  duration_sec: number
  output_bytes: number
  blocked_count: number
  alert_count: number
  truncated_count: number
}

export interface AuditEvent {
  id: number
  event_uid: string
  agent_id: string
  hostname: string
  host_ip: string
  event_type: 'BLOCKED' | 'ALERT' | 'TRUNCATED'
  source: string
  rule_id: string
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW'
  action: string
  pid: number
  login_uid: number
  username: string
  mnt_ns_inum: number
  tty_name: string
  binary: string
  target: string
  session_key: string
  session_uid: string
  session_id: number | null
  rel_sec: number
  status: 'open' | 'acknowledged' | 'resolved' | 'false_positive'
  note: string
  handled_by: string
  handled_at: string | null
  occurred_at: string
}

export interface OperationLog {
  id: number
  user_id: number
  username: string
  role: string
  action: string
  resource: string
  detail: string
  client_ip: string
  status: 'success' | 'failed'
  created_at: string
}

export interface TrendPoint {
  date: string
  blocked: number
  alert: number
  sessions: number
}

export interface NamedCount {
  name: string
  count: number
}

export interface DashboardStats {
  total_agents: number
  online_agents: number
  latest_rules_version: number
  total_sessions: number
  active_sessions: number
  total_blocked: number
  total_alerts: number
  critical_events: number
  open_events: number
  total_storage_size: number
  total_users: number
  trend_7d: TrendPoint[]
  severity_dist: NamedCount[]
  source_dist: NamedCount[]
  top_rules: NamedCount[]
  top_binaries: NamedCount[]
  top_hosts: NamedCount[]
  recent_events: AuditEvent[]
}

export interface TargetRuleConfig {
  path: string
  match_mode: string
}

export interface CommandRuleConfig {
  id: string
  name: string
  enabled: boolean
  binary?: string
  binaries?: string[]
  binary_match?: string
  require_recursive_flag?: boolean
  require_force_flag?: boolean
  require_flush_flag?: boolean
  match_dd_of?: boolean
  action: string
  severity: string
  targets?: TargetRuleConfig[]
}

export interface VFSRuleConfig {
  id: string
  name: string
  enabled: boolean
  ops: string[]
  action: string
  severity: string
  targets: TargetRuleConfig[]
}

export interface RuleConfig {
  version: string
  recording: {
    enabled: boolean | null
    output_dir: string
    format: string
    idle_timeout: string
    flush_interval: string
  }
  lsm: {
    mode: string
    vfs_protection: boolean | null
    scope: string
    exempt_comms: string[]
  }
  command_rules: CommandRuleConfig[]
  vfs_rules: VFSRuleConfig[]
  alerting: {
    inject_tty_banner: boolean | null
    log_non_tty_blocks: boolean | null
  }
}

export interface RulesResponse {
  rules_path: string
  policy_version: number
  raw_yaml: string
  config: RuleConfig
  summary: {
    cmd_slots: number
    max_cmd_slots: number
    target_slots: number
    max_target_slots: number
    vfs_slots: number
    max_vfs_slots: number
    exempt_slots: number
    max_exempt_slots: number
    compile_warnings: string[] | null
  }
  engine: EngineStatus
}

export interface TranscriptLine {
  time: number
  text: string
}

export interface PaginatedResponse<T> {
  items: T[]
  total: number
  page: number
  page_size: number
}

// ==================== WebSSH 堡垒机与 SSH 审计类型 ====================

export type SSHAuthType = 'password' | 'private_key' | 'manual'

export interface SSHAsset {
  id: number
  name: string
  host: string
  port: number
  group_name: string
  agent_id: string
  username: string
  auth_type: SSHAuthType
  has_secret: boolean
  has_passphrase: boolean
  host_key_fingerprint: string
  use_agent_tunnel: boolean
  tunnel_online: boolean
  allow_viewer: boolean
  block_dangerous: boolean
  description: string
  tags: string
  last_connected_at: string | null
  created_by: string
  created_at: string
  updated_at: string
}

export interface SSHSession {
  id: number
  session_uid: string
  asset_id: number | null
  asset_name: string
  host: string
  port: number
  remote_user: string
  web_user_id: number
  web_username: string
  client_ip: string
  cols: number
  rows: number
  status: 'active' | 'closed' | 'kicked' | 'failed'
  error_msg: string
  file_name: string
  file_path: string
  file_size: number
  storage_backend?: 'local' | 's3'
  storage_key?: string
  command_count: number
  danger_count: number
  output_bytes: number
  kicked_by: string
  started_at: string
  ended_at: string | null
  duration_sec: number
}

export interface SSHCommandLog {
  id: number
  session_id: number
  session_uid: string
  asset_name: string
  host: string
  remote_user: string
  web_username: string
  command: string
  risk_level: 'NORMAL' | 'MEDIUM' | 'HIGH' | 'CRITICAL'
  matched_rule: string
  action: 'ALLOW' | 'ALERT' | 'BLOCK'
  rel_sec: number
  executed_at: string
}

export interface ActiveSSHSession {
  session_id: number
  session_uid: string
  asset_id: number | null
  asset_name: string
  host: string
  port: number
  remote_user: string
  web_user_id: number
  web_username: string
  client_ip: string
  cols: number
  rows: number
  started_at: string
  duration_sec: number
  command_count: number
  danger_count: number
  output_bytes: number
  watcher_count: number
  block_dangerous: boolean
}

export interface SSHStats {
  total_assets: number
  total_sessions: number
  active_sessions: number
  total_commands: number
  danger_commands: number
  blocked_commands: number
  file_ops_count: number
}

export interface SFTPFileEntry {
  name: string
  path: string
  size: number
  is_dir: boolean
  mode: string
  mod_time: string
}

export interface SSHFileLog {
  id: number
  session_id: number
  session_uid: string
  asset_name: string
  host: string
  remote_user: string
  web_username: string
  client_ip: string
  action: 'UPLOAD' | 'DOWNLOAD' | 'MKDIR' | 'DELETE' | 'RENAME'
  path: string
  target_path: string
  file_size: number
  sha256: string
  status: 'success' | 'blocked' | 'failed'
  error_msg: string
  occurred_at: string
}

export interface SSHSettings {
  watermark_enabled: boolean
  watermark_text: string
}

export interface SSHSettingsResponse {
  settings: SSHSettings
  gateway_enabled: boolean
  gateway_addr: string
  gateway_port: number
  client_ip: string
  online_tunnels: string[] | null
}

export type NotifyChannelType =
  | 'feishu'
  | 'dingtalk'
  | 'wecom'
  | 'slack'
  | 'teams'
  | 'pagerduty'
  | 'discord'
  | 'email'
  | 'webhook'

export interface NotifyChannel {
  id: number
  name: string
  type: NotifyChannelType
  webhook_url: string
  has_secret: boolean
  enabled: boolean
  min_severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW'
  event_types: string
  last_status: string
  last_error: string
  last_sent_at: string | null
  created_by: string
  created_at: string
  updated_at: string
}

export interface SSHTestResult {
  ok: boolean
  latency_ms: number
  fingerprint: string
  error?: string
}

export interface EffectiveAssetPerms {
  allowed: boolean
  allow_ssh: boolean
  allow_sftp_upload: boolean
  allow_sftp_download: boolean
  allow_sftp_delete: boolean
  force_block_danger: boolean
}

export interface UserGroup {
  id: number
  name: string
  description: string
  member_ids?: number[]
  member_count: number
  created_by: string
  created_at: string
}

export interface UserSSHKey {
  id: number
  user_id: number
  username?: string
  name: string
  key_type: string
  public_key: string
  fingerprint: string
  last_used_at: string | null
  created_at: string
}

export interface AccessPolicy {
  id: number
  name: string
  enabled: boolean
  user_id: number | null
  user_group_id: number | null
  asset_id: number | null
  asset_group: string
  allow_ssh: boolean
  allow_sftp_upload: boolean
  allow_sftp_download: boolean
  allow_sftp_delete: boolean
  force_block_danger: boolean
  starts_at: string | null
  expires_at: string | null
  comment: string
  created_by: string
  username?: string
  user_group_name?: string
  asset_name?: string
  active_now: boolean
}

export interface AuthSecuritySettings {
  require_mfa_all: boolean
  require_mfa_gateway: boolean
  ldap: {
    enabled: boolean
    url: string
    start_tls: boolean
    skip_tls_verify: boolean
    bind_dn: string
    has_bind_password: boolean
    base_dn: string
    user_filter: string
    display_attr: string
    admin_group_dn: string
  }
  oidc: {
    enabled: boolean
    provider_preset?: string
    provider_name: string
    issuer_url: string
    auth_url: string
    token_url: string
    userinfo_url: string
    client_id: string
    has_client_secret: boolean
    redirect_url: string
    scopes: string
    username_claim: string
    display_claim: string
    admin_group_claim: string
    admin_group_value: string
    sync_groups?: boolean
  }
}

export interface AuthProvidersResponse {
  ldap_enabled: boolean
  oidc_enabled: boolean
  oidc_name: string
  require_mfa_all: boolean
}

export interface StorageStatusResponse {
  database: {
    driver: 'sqlite' | 'mysql' | string
    summary: string
  }
  storage: {
    backend: 'local' | 's3' | string
    local_dir: string
    s3_enabled: boolean
    s3_endpoint?: string
    s3_region?: string
    s3_bucket?: string
    s3_prefix?: string
    s3_use_ssl: boolean
    delete_local_after: boolean
    queue_pending: number
    archived_ok: number
    archived_failed: number
  }
  counts: {
    tty_local: number
    tty_s3: number
    ssh_local: number
    ssh_s3: number
  }
}

// ==================== Phase 3: 多协议 (DB/K8s/RDP-VNC) 与批量运维类型 ====================

export interface DBAsset {
  id: number
  name: string
  engine: 'mysql' | 'postgres' | 'redis'
  host: string
  port: number
  database_name: string
  username: string
  has_password: boolean
  group_name: string
  allow_viewer: boolean
  block_dangerous: boolean
  description: string
  last_connected_at: string | null
  created_by: string
}

export interface DBAuditLog {
  id: number
  asset_id: number
  asset_name: string
  engine: string
  host: string
  database_name: string
  web_username: string
  client_ip: string
  statement: string
  risk_level: string
  matched_rule: string
  action: string
  duration_ms: number
  row_count: number
  status: string
  error_msg: string
  executed_at: string
}

export interface DBExecResult {
  columns: string[]
  rows: string[][]
  affected_rows: number
  truncated: boolean
  duration_ms: number
}

export interface K8sCluster {
  id: number
  name: string
  api_server: string
  has_kubeconfig: boolean
  default_namespace: string
  allow_viewer: boolean
  block_dangerous: boolean
  description: string
  created_by: string
}

export interface K8sPodSummary {
  name: string
  namespace: string
  phase: string
  pod_ip: string
  node_name: string
  containers: string[]
}

export interface DesktopAsset {
  id: number
  name: string
  protocol: 'rdp' | 'vnc'
  host: string
  port: number
  username: string
  has_password: boolean
  domain: string
  security_mode: string
  guacd_addr: string
  group_name: string
  allow_viewer: boolean
  description: string
}

export interface DesktopSession {
  id: number
  session_uid: string
  asset_id: number
  asset_name: string
  protocol: string
  host: string
  port: number
  web_username: string
  client_ip: string
  status: string
  error_msg: string
  recording_size: number
  storage_backend: string
  started_at: string
  duration_sec: number
}

export interface BatchJob {
  id: number
  job_uid: string
  name: string
  job_type: 'command' | 'script'
  content: string
  total_targets: number
  success_count: number
  failed_count: number
  blocked_count: number
  status: string
  created_by: string
  started_at: string
  finished_at: string | null
}

export interface BatchJobResult {
  id: number
  job_id: number
  asset_id: number
  asset_name: string
  host: string
  status: string
  exit_code: number
  stdout: string
  stderr: string
  duration_ms: number
  executed_at: string
}

export interface CredentialRotationLog {
  id: number
  asset_id: number
  asset_name: string
  host: string
  remote_user: string
  rotation_type: string
  status: string
  message: string
  executed_by: string
  executed_at: string
}

// ==================== Phase 4: WireGuard 零信任 VPN 审计与录像归因类型 ====================

export interface WGServerConfig {
  enabled: boolean
  interface_name: string
  listen_port: number
  subnet_cidr: string
  server_vpn_ip: string
  public_endpoint: string
  dns: string
  allowed_cidrs: string
  public_key: string
  enforce_bastion_only: boolean
  bastion_ports: string
  auto_apply_kernel: boolean
  kernel_synced: boolean
  kernel_status_message: string
}

export interface WGPeer {
  id: number
  user_id: number
  username: string
  device_name: string
  vpn_ip: string
  public_key: string
  enabled: boolean
  expires_at: string | null
  last_endpoint: string
  last_handshake_at: string | null
  rx_bytes: number
  tx_bytes: number
  online: boolean
  created_by: string
  created_at: string
}

export interface WGACLRule {
  id: number
  name: string
  priority: number
  enabled: boolean
  subject_type: 'all' | 'user' | 'group' | 'peer'
  subject_val: string
  dst_cidr: string
  protocol: 'tcp' | 'udp' | 'icmp' | 'any'
  port_range: string
  action: 'ALLOW' | 'DENY'
  comment: string
  created_by: string
}

export interface WGFlowLog {
  id: number
  peer_id: number
  username: string
  device_name: string
  vpn_ip: string
  dst_ip: string
  dst_port: number
  protocol: string
  bytes_sent: number
  bytes_recv: number
  action: 'ALLOW' | 'BLOCK'
  matched_rule: string
  linked_session_type: 'ssh' | 'tty' | 'desktop' | ''
  linked_session_id: number | null
  occurred_at: string
}

// ==================== 全文检索与跨录像搜屏 (FTS5 trigram / MySQL ngram) ====================

export interface RecordingSearchHit {
  chunk_id: number
  session_type: 'tty' | 'ssh'
  session_id: number
  session_uid: string
  protocol: string
  agent_id: string
  host: string
  asset_name: string
  username: string
  match_sec: number
  start_sec: number
  end_sec: number
  match_line: string
  snippet_before: string
  snippet_match: string
  snippet_after: string
  context_before: string
  context_after: string
  hit_count: number
  recorded_at: string
}

export interface GlobalSearchResult {
  query: string
  scope: string
  engine: string
  db_driver: string
  took_ms: number
  page: number
  page_size: number
  recordings: RecordingSearchHit[]
  recordings_total: number
  commands: SSHCommandLog[]
  commands_total: number
  events: AuditEvent[]
  events_total: number
  db_logs: DBAuditLog[]
  db_logs_total: number
}

export interface SearchIndexStatus {
  engine: string
  db_driver: string
  tokenizer: string
  total_tty_sessions: number
  total_ssh_sessions: number
  indexed_recordings: number
  empty_recordings: number
  error_recordings: number
  pending_recordings: number
  total_text_chunks: number
  total_indexed_chars: number
  total_commands: number
  total_audit_events: number
  total_db_audit_logs: number
}

// ==================== SIEM 流式外发 & Prometheus 可观测性类型 ====================

export interface SIEMSyslogConfig {
  enabled: boolean
  protocol: 'tcp' | 'tls' | 'udp' | string
  address: string
  format: 'cef' | 'json' | string
  skip_tls_verify: boolean
  min_severity: string
}

export interface SIEMSplunkConfig {
  enabled: boolean
  endpoint: string
  has_token: boolean
  index: string
  source: string
  sourcetype: string
  skip_tls_verify: boolean
  min_severity: string
}

export interface SIEMDatadogConfig {
  enabled: boolean
  site: string
  endpoint: string
  has_api_key: boolean
  service: string
  env: string
  tags: string
  min_severity: string
}

export interface SIEMConfig {
  syslog: SIEMSyslogConfig
  splunk: SIEMSplunkConfig
  datadog: SIEMDatadogConfig
}

export interface SIEMDeliveryStat {
  ok: number
  error: number
}

export interface SIEMConfigResponse {
  config: SIEMConfig
  stats: Record<string, SIEMDeliveryStat>
  notify_stats?: Record<string, SIEMDeliveryStat>
  prometheus_endpoint: string
  prometheus_token_required: boolean
}

export interface SIEMSinkTestResult {
  enabled: boolean
  ok: boolean
  error?: string
  latency_ms: number
}

