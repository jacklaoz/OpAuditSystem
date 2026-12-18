package store

import "time"

const (
	RoleAdmin  = "admin"
	RoleViewer = "viewer"

	SessionStatusActive   = "active"
	SessionStatusArchived = "archived"
	SessionStatusMissing  = "missing"

	EventStatusOpen          = "open"
	EventStatusAcknowledged  = "acknowledged"
	EventStatusResolved      = "resolved"
	EventStatusFalsePositive = "false_positive"

	AgentStatusOnline   = "online"
	AgentStatusOffline  = "offline"
	AgentStatusDisabled = "disabled"

	SSHAuthPassword   = "password"
	SSHAuthPrivateKey = "private_key"
	SSHAuthManual     = "manual"

	SSHSessionActive = "active"
	SSHSessionClosed = "closed"
	SSHSessionKicked = "kicked"
	SSHSessionFailed = "failed"

	SSHRiskNormal   = "NORMAL"
	SSHRiskMedium   = "MEDIUM"
	SSHRiskHigh     = "HIGH"
	SSHRiskCritical = "CRITICAL"

	SSHCmdActionAllow = "ALLOW"
	SSHCmdActionAlert = "ALERT"
	SSHCmdActionBlock = "BLOCK"
)

// User 分级管理账号（admin: 管理员, viewer: 普通只读查看用户）
type User struct {
	ID                uint       `gorm:"primaryKey" json:"id"`
	Username          string     `gorm:"uniqueIndex;size:64;not null" json:"username"`
	DisplayName       string     `gorm:"size:128;not null" json:"display_name"`
	PasswordHash      string     `gorm:"size:255;not null" json:"-"`
	Role              string     `gorm:"size:16;not null;index" json:"role"`
	AuthSource        string     `gorm:"column:auth_source;size:24;not null;default:local" json:"auth_source"` // local | ldap | oidc
	Enabled           bool       `gorm:"not null;default:true" json:"enabled"`
	MFAEnabled        bool       `gorm:"column:mfa_enabled;not null;default:false" json:"mfa_enabled"`
	MFASecretEnc      string     `gorm:"column:mfa_secret_enc;type:text" json:"-"`
	MFARecoveryHashes string     `gorm:"column:mfa_recovery_hashes;type:text" json:"-"`
	LastTOTPStep      int64      `gorm:"column:last_totp_step;not null;default:0" json:"-"`
	LastLoginAt       *time.Time `json:"last_login_at"`
	LastLoginIP       string     `gorm:"size:64" json:"last_login_ip"`
	CreatedAt         time.Time  `json:"created_at"`
	UpdatedAt         time.Time  `json:"updated_at"`
}

// Agent 接入中心管理后台的主机节点
type Agent struct {
	ID               uint       `gorm:"primaryKey" json:"id"`
	AgentID          string     `gorm:"uniqueIndex;size:128;not null" json:"agent_id"`
	Hostname         string     `gorm:"size:128;index;not null" json:"hostname"`
	IP               string     `gorm:"size:64;index" json:"ip"`
	GroupName        string     `gorm:"size:64;index;not null;default:default" json:"group_name"`
	OSInfo           string     `gorm:"column:os_info;size:128" json:"os_info"`
	KernelVersion    string     `gorm:"column:kernel_version;size:128" json:"kernel_version"`
	Arch             string     `gorm:"column:arch;size:32" json:"arch"`
	AgentVersion     string     `gorm:"column:agent_version;size:32" json:"agent_version"`
	LSMMode          string     `gorm:"column:lsm_mode;size:16" json:"lsm_mode"`
	LSMExecActive    bool       `gorm:"column:lsm_exec_active" json:"lsm_exec_active"`
	LSMVFSActive     bool       `gorm:"column:lsm_vfs_active" json:"lsm_vfs_active"`
	LSMScope         string     `gorm:"column:lsm_scope;size:32" json:"lsm_scope"`
	AttachedHooks    string     `gorm:"column:attached_hooks;type:text" json:"attached_hooks"` // 逗号分隔的已挂载 Hook
	RecordingEnabled bool       `gorm:"column:recording_enabled" json:"recording_enabled"`
	RulesVersion     int64      `gorm:"column:rules_version" json:"rules_version"`
	RulesError       string     `gorm:"column:rules_error;size:512" json:"rules_error"`
	ActiveSessions   int        `gorm:"column:active_sessions" json:"active_sessions"`
	PendingSpool     int        `gorm:"column:pending_spool" json:"pending_spool"`
	Status           string     `gorm:"size:16;index;not null;default:online" json:"status"` // online | offline | disabled
	TokenHash        string     `gorm:"size:64;not null" json:"-"`
	LastHeartbeatAt  *time.Time `gorm:"index" json:"last_heartbeat_at"`
	RegisteredAt     time.Time  `json:"registered_at"`
	CreatedAt        time.Time  `json:"created_at"`
	UpdatedAt        time.Time  `json:"updated_at"`
}

// PolicyVersion 中心化策略版本历史（用于多机 Agent 自动拉取与热更新同步）
type PolicyVersion struct {
	ID        uint      `gorm:"primaryKey" json:"id"`
	Version   int64     `gorm:"uniqueIndex;not null" json:"version"`
	RawYAML   string    `gorm:"type:text;not null" json:"raw_yaml,omitempty"`
	SHA256    string    `gorm:"size:64;not null" json:"sha256"`
	Comment   string    `gorm:"size:256" json:"comment"`
	CreatedBy string    `gorm:"size:64" json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
}

// TTYSession 终端操作录像会话记录（支持多机汇总）
type TTYSession struct {
	ID             uint       `gorm:"primaryKey" json:"id"`
	SessionUID     string     `gorm:"column:session_uid;uniqueIndex;size:255" json:"session_uid"` // 全局唯一：<agent_id>:<file_name>
	AgentID        string     `gorm:"column:agent_id;index;size:128" json:"agent_id"`
	Hostname       string     `gorm:"column:hostname;size:128;index" json:"hostname"`
	HostIP         string     `gorm:"column:host_ip;size:64;index" json:"host_ip"`
	SessionKey     string     `gorm:"column:session_key;index;size:128;not null" json:"session_key"`
	MntNsInum      uint32     `gorm:"column:mnt_ns_inum;index" json:"mnt_ns_inum"`
	TTYName        string     `gorm:"column:tty_name;size:32;index" json:"tty_name"`
	LoginUID       uint32     `gorm:"column:login_uid;index" json:"login_uid"`
	Username       string     `gorm:"size:64;index" json:"username"`
	FileName       string     `gorm:"index;size:255;not null" json:"file_name"`
	FilePath       string     `gorm:"size:512;not null" json:"file_path"`
	FileSize       int64      `json:"file_size"`
	StorageBackend string     `gorm:"column:storage_backend;size:16;index;not null;default:local" json:"storage_backend"` // local | s3
	StorageKey     string     `gorm:"column:storage_key;size:512" json:"storage_key"`
	Uploaded       bool       `gorm:"default:true" json:"uploaded"`
	Status         string     `gorm:"size:16;index;not null" json:"status"`
	StartedAt      time.Time  `gorm:"index" json:"started_at"`
	EndedAt        *time.Time `json:"ended_at"`
	DurationSec    float64    `json:"duration_sec"`
	OutputBytes    int64      `json:"output_bytes"`
	BlockedCount   int        `json:"blocked_count"`
	AlertCount     int        `json:"alert_count"`
	TruncatedCount int        `json:"truncated_count"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
}

// AuditEvent 安全阻断、告警与截断审计日志（支持多机汇总与幂等去重）
type AuditEvent struct {
	ID         uint       `gorm:"primaryKey" json:"id"`
	EventUID   string     `gorm:"column:event_uid;uniqueIndex;size:128" json:"event_uid"` // 全局唯一去重键
	AgentID    string     `gorm:"column:agent_id;index;size:128" json:"agent_id"`
	Hostname   string     `gorm:"column:hostname;size:128;index" json:"hostname"`
	HostIP     string     `gorm:"column:host_ip;size:64" json:"host_ip"`
	EventType  string     `gorm:"column:event_type;size:16;index;not null" json:"event_type"` // BLOCKED | ALERT | TRUNCATED
	Source     string     `gorm:"column:source;size:64;index" json:"source"`
	RuleID     string     `gorm:"column:rule_id;size:64;index" json:"rule_id"`
	Severity   string     `gorm:"column:severity;size:16;index" json:"severity"`
	Action     string     `gorm:"column:action;size:16;index" json:"action"`
	Pid        uint32     `gorm:"column:pid" json:"pid"`
	LoginUID   uint32     `gorm:"column:login_uid;index" json:"login_uid"`
	Username   string     `gorm:"column:username;size:64;index" json:"username"`
	MntNsInum  uint32     `gorm:"column:mnt_ns_inum" json:"mnt_ns_inum"`
	TTYName    string     `gorm:"column:tty_name;size:32;index" json:"tty_name"`
	Binary     string     `gorm:"column:binary;size:64;index" json:"binary"`
	Target     string     `gorm:"column:target;size:256;index" json:"target"`
	SessionKey string     `gorm:"column:session_key;size:128;index" json:"session_key"`
	SessionUID string     `gorm:"column:session_uid;size:255;index" json:"session_uid"`
	SessionID  *uint      `gorm:"column:session_id;index" json:"session_id"`
	RelSec     float64    `json:"rel_sec"`
	Status     string     `gorm:"size:24;index;not null;default:open" json:"status"`
	Note       string     `gorm:"size:512" json:"note"`
	HandledBy  string     `gorm:"size:64" json:"handled_by"`
	HandledAt  *time.Time `json:"handled_at"`
	OccurredAt time.Time  `gorm:"index" json:"occurred_at"`
	CreatedAt  time.Time  `json:"created_at"`
}

// OperationLog 管理后台操作审计日志
type OperationLog struct {
	ID        uint      `gorm:"primaryKey" json:"id"`
	UserID    uint      `gorm:"index" json:"user_id"`
	Username  string    `gorm:"size:64;index" json:"username"`
	Role      string    `gorm:"size:16" json:"role"`
	Action    string    `gorm:"size:48;index" json:"action"`
	Resource  string    `gorm:"size:128" json:"resource"`
	Detail    string    `gorm:"size:512" json:"detail"`
	ClientIP  string    `gorm:"size:64" json:"client_ip"`
	Status    string    `gorm:"size:16;index" json:"status"`
	CreatedAt time.Time `gorm:"index" json:"created_at"`
}

// SystemSetting 持久化系统内部配置（JWT 密钥、集群注册令牌等）
type SystemSetting struct {
	Key       string    `gorm:"primaryKey;size:64"`
	Value     string    `gorm:"type:text;not null"`
	UpdatedAt time.Time
}

type AgentQuery struct {
	Q         string
	GroupName string
	Status    string
}

type SessionQuery struct {
	Q         string
	AgentID   string
	Hostname  string
	TTYName   string
	Username  string
	LoginUID  *uint32
	Status    string
	HasAlerts bool
	From      *time.Time
	To        *time.Time
	Page      int
	PageSize  int
}

type EventQuery struct {
	Q         string
	AgentID   string
	Hostname  string
	EventType string
	Severity  string
	Source    string
	RuleID    string
	Binary    string
	TTYName   string
	Username  string
	LoginUID  *uint32
	Status    string
	SessionID *uint
	From      *time.Time
	To        *time.Time
	Page      int
	PageSize  int
}

type OpLogQuery struct {
	Q        string
	Username string
	Action   string
	Status   string
	From     *time.Time
	To       *time.Time
	Page     int
	PageSize int
}

type TrendPoint struct {
	Date     string `json:"date"`
	Blocked  int64  `json:"blocked"`
	Alert    int64  `json:"alert"`
	Sessions int64  `json:"sessions"`
}

type NamedCount struct {
	Name  string `json:"name"`
	Count int64  `json:"count"`
}

type DashboardStats struct {
	TotalAgents        int64        `json:"total_agents"`
	OnlineAgents       int64        `json:"online_agents"`
	LatestRulesVersion int64        `json:"latest_rules_version"`
	TotalSessions      int64        `json:"total_sessions"`
	ActiveSessions     int64        `json:"active_sessions"`
	TotalBlocked       int64        `json:"total_blocked"`
	TotalAlerts        int64        `json:"total_alerts"`
	CriticalEvents     int64        `json:"critical_events"`
	OpenEvents         int64        `json:"open_events"`
	TotalStorageSize   int64        `json:"total_storage_size"`
	TotalUsers         int64        `json:"total_users"`
	Trend7d            []TrendPoint `json:"trend_7d"`
	SeverityDist       []NamedCount `json:"severity_dist"`
	SourceDist         []NamedCount `json:"source_dist"`
	TopRules           []NamedCount `json:"top_rules"`
	TopBinaries        []NamedCount `json:"top_binaries"`
	TopHosts           []NamedCount `json:"top_hosts"`
	RecentEvents       []AuditEvent `json:"recent_events"`
}

// ==================== WebSSH 堡垒机与 SSH 审计模型 ====================

// SSHAsset 后台托管的可通过 WebSSH 登录的服务器资产清单
type SSHAsset struct {
	ID                  uint       `gorm:"primaryKey" json:"id"`
	Name                string     `gorm:"size:128;index;not null" json:"name"`
	Host                string     `gorm:"column:host;size:128;index;not null" json:"host"`
	Port                int        `gorm:"column:port;not null;default:22" json:"port"`
	GroupName           string     `gorm:"column:group_name;size:64;index;not null;default:default" json:"group_name"`
	AgentID             string     `gorm:"column:agent_id;size:128;index" json:"agent_id"`
	Username            string     `gorm:"column:username;size:64;not null;default:root" json:"username"`
	AuthType            string     `gorm:"column:auth_type;size:24;not null;default:manual" json:"auth_type"` // password | private_key | manual
	EncryptedSecret     string     `gorm:"column:encrypted_secret;type:text" json:"-"`
	EncryptedPassphrase string     `gorm:"column:encrypted_passphrase;type:text" json:"-"`
	HasSecret           bool       `gorm:"-" json:"has_secret"`
	HasPassphrase       bool       `gorm:"-" json:"has_passphrase"`
	HostKeyFingerprint  string     `gorm:"column:host_key_fingerprint;size:128" json:"host_key_fingerprint"`
	UseAgentTunnel      bool                 `gorm:"column:use_agent_tunnel;not null;default:false" json:"use_agent_tunnel"`
	TunnelOnline        bool                 `gorm:"-" json:"tunnel_online"`
	AllowViewer         bool                 `gorm:"column:allow_viewer;not null;default:false" json:"allow_viewer"`
	EffectivePerms      *EffectiveAssetPerms `gorm:"-" json:"effective_perms,omitempty"`
	BlockDangerous      bool                 `gorm:"column:block_dangerous;not null;default:true" json:"block_dangerous"`
	Description         string     `gorm:"column:description;size:256" json:"description"`
	Tags                string     `gorm:"column:tags;size:256" json:"tags"`
	LastConnectedAt     *time.Time `gorm:"column:last_connected_at" json:"last_connected_at"`
	CreatedBy           string     `gorm:"column:created_by;size:64" json:"created_by"`
	CreatedAt           time.Time  `json:"created_at"`
	UpdatedAt           time.Time  `json:"updated_at"`
}

// SSHSession WebSSH 登录审计会话（全程录制 .cast.gz 并追踪平台账号与远端 SSH 账号）
type SSHSession struct {
	ID           uint       `gorm:"primaryKey" json:"id"`
	SessionUID   string     `gorm:"column:session_uid;uniqueIndex;size:128;not null" json:"session_uid"`
	AssetID      *uint      `gorm:"column:asset_id;index" json:"asset_id"`
	AssetName    string     `gorm:"column:asset_name;size:128;index" json:"asset_name"`
	Host         string     `gorm:"column:host;size:128;index;not null" json:"host"`
	Port         int        `gorm:"column:port;not null;default:22" json:"port"`
	RemoteUser   string     `gorm:"column:remote_user;size:64;index;not null" json:"remote_user"`
	WebUserID    uint       `gorm:"column:web_user_id;index;not null" json:"web_user_id"`
	WebUsername  string     `gorm:"column:web_username;size:64;index;not null" json:"web_username"`
	ClientIP     string     `gorm:"column:client_ip;size:64" json:"client_ip"`
	Cols         int        `gorm:"column:cols;default:120" json:"cols"`
	Rows         int        `gorm:"column:rows;default:36" json:"rows"`
	Status       string     `gorm:"column:status;size:24;index;not null;default:active" json:"status"` // active | closed | kicked | failed
	ErrorMsg     string     `gorm:"column:error_msg;size:512" json:"error_msg"`
	FileName       string     `gorm:"column:file_name;size:255" json:"file_name"`
	FilePath       string     `gorm:"column:file_path;size:512" json:"file_path"`
	FileSize       int64      `gorm:"column:file_size" json:"file_size"`
	StorageBackend string     `gorm:"column:storage_backend;size:16;index;not null;default:local" json:"storage_backend"` // local | s3
	StorageKey     string     `gorm:"column:storage_key;size:512" json:"storage_key"`
	CommandCount   int        `gorm:"column:command_count" json:"command_count"`
	DangerCount  int        `gorm:"column:danger_count" json:"danger_count"`
	OutputBytes  int64      `gorm:"column:output_bytes" json:"output_bytes"`
	KickedBy     string     `gorm:"column:kicked_by;size:64" json:"kicked_by"`
	StartedAt    time.Time  `gorm:"column:started_at;index" json:"started_at"`
	EndedAt      *time.Time `gorm:"column:ended_at" json:"ended_at"`
	DurationSec  float64    `gorm:"column:duration_sec" json:"duration_sec"`
	CreatedAt    time.Time  `json:"created_at"`
	UpdatedAt    time.Time  `json:"updated_at"`
}

// SSHCommandLog WebSSH 逐条命令审计记录（支持按录像相对时间精确跳转）
type SSHCommandLog struct {
	ID          uint      `gorm:"primaryKey" json:"id"`
	SessionID   uint      `gorm:"column:session_id;index;not null" json:"session_id"`
	SessionUID  string    `gorm:"column:session_uid;index;size:128;not null" json:"session_uid"`
	AssetName   string    `gorm:"column:asset_name;size:128;index" json:"asset_name"`
	Host        string    `gorm:"column:host;size:128;index" json:"host"`
	RemoteUser  string    `gorm:"column:remote_user;size:64" json:"remote_user"`
	WebUsername string    `gorm:"column:web_username;size:64;index" json:"web_username"`
	Command     string    `gorm:"column:command;size:1024" json:"command"`
	RiskLevel   string    `gorm:"column:risk_level;size:16;index;not null;default:NORMAL" json:"risk_level"` // NORMAL | MEDIUM | HIGH | CRITICAL
	MatchedRule string    `gorm:"column:matched_rule;size:64;index" json:"matched_rule"`
	Action      string    `gorm:"column:action;size:16;index;not null;default:ALLOW" json:"action"` // ALLOW | ALERT | BLOCK
	RelSec      float64   `gorm:"column:rel_sec" json:"rel_sec"`
	ExecutedAt  time.Time `gorm:"column:executed_at;index" json:"executed_at"`
}

type SSHAssetQuery struct {
	Q         string
	GroupName string
}

type SSHSessionQuery struct {
	Q           string
	Host        string
	WebUsername string
	RemoteUser  string
	Status      string
	HasDanger   bool
	From        *time.Time
	To          *time.Time
	Page        int
	PageSize    int
}

type SSHCommandQuery struct {
	Q           string
	SessionID   *uint
	Host        string
	WebUsername string
	RiskLevel   string
	Action      string
	From        *time.Time
	To          *time.Time
	Page        int
	PageSize    int
}

type SSHStats struct {
	TotalAssets    int64 `json:"total_assets"`
	TotalSessions  int64 `json:"total_sessions"`
	ActiveSessions int64 `json:"active_sessions"`
	TotalCommands  int64 `json:"total_commands"`
	DangerCommands int64 `json:"danger_commands"`
	BlockedCmds    int64 `json:"blocked_commands"`
	FileOpsCount   int64 `json:"file_ops_count"`
}

// SSHFileLog SFTP 网页文件传输与操作审计日志
type SSHFileLog struct {
	ID          uint      `gorm:"primaryKey" json:"id"`
	SessionID   uint      `gorm:"column:session_id;index" json:"session_id"`
	SessionUID  string    `gorm:"column:session_uid;index;size:128" json:"session_uid"`
	AssetName   string    `gorm:"column:asset_name;size:128;index" json:"asset_name"`
	Host        string    `gorm:"column:host;size:128;index" json:"host"`
	RemoteUser  string    `gorm:"column:remote_user;size:64" json:"remote_user"`
	WebUsername string    `gorm:"column:web_username;size:64;index" json:"web_username"`
	ClientIP    string    `gorm:"column:client_ip;size:64" json:"client_ip"`
	Action      string    `gorm:"column:action;size:24;index;not null" json:"action"` // UPLOAD | DOWNLOAD | MKDIR | DELETE | RENAME
	Path        string    `gorm:"column:path;size:512" json:"path"`
	TargetPath  string    `gorm:"column:target_path;size:512" json:"target_path"`
	FileSize    int64     `gorm:"column:file_size" json:"file_size"`
	SHA256      string    `gorm:"column:sha256;size:64" json:"sha256"`
	Status      string    `gorm:"column:status;size:24;index;not null;default:success" json:"status"` // success | blocked | failed
	ErrorMsg    string    `gorm:"column:error_msg;size:512" json:"error_msg"`
	OccurredAt  time.Time `gorm:"column:occurred_at;index" json:"occurred_at"`
}

type SSHFileQuery struct {
	Q           string
	SessionID   *uint
	WebUsername string
	Action      string
	Status      string
	Page        int
	PageSize    int
}

// NotifyChannel 飞书 / 钉钉 / 企业微信 / 通用 Webhook 告警通知渠道
type NotifyChannel struct {
	ID          uint       `gorm:"primaryKey" json:"id"`
	Name        string     `gorm:"column:name;size:128;not null" json:"name"`
	Type        string     `gorm:"column:type;size:24;index;not null" json:"type"` // feishu | dingtalk | wecom | webhook
	WebhookURL  string     `gorm:"column:webhook_url;size:512;not null" json:"webhook_url"`
	Secret      string     `gorm:"column:secret;size:256" json:"-"`
	HasSecret   bool       `gorm:"-" json:"has_secret"`
	Enabled     bool       `gorm:"column:enabled;not null;default:true" json:"enabled"`
	MinSeverity string     `gorm:"column:min_severity;size:16;not null;default:HIGH" json:"min_severity"` // CRITICAL | HIGH | MEDIUM | LOW
	EventTypes  string     `gorm:"column:event_types;size:128;not null;default:BLOCKED,ALERT" json:"event_types"`
	LastStatus  string     `gorm:"column:last_status;size:24" json:"last_status"`
	LastError   string     `gorm:"column:last_error;size:512" json:"last_error"`
	LastSentAt  *time.Time `gorm:"column:last_sent_at" json:"last_sent_at"`
	CreatedBy   string     `gorm:"column:created_by;size:64" json:"created_by"`
	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
}

type SSHSettings struct {
	WatermarkEnabled bool   `json:"watermark_enabled"`
	WatermarkText    string `json:"watermark_text"`
}
