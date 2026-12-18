package store

import "time"

// ==================== Phase 3: 多协议 (DB/K8s/RDP-VNC) 审计、批量运维与资产改密轮换模型 ====================

// DBAsset 受控数据库资产（MySQL / PostgreSQL / Redis）
type DBAsset struct {
	ID                uint       `gorm:"primaryKey" json:"id"`
	Name              string     `gorm:"column:name;size:128;index;not null" json:"name"`
	Engine            string     `gorm:"column:engine;size:24;index;not null" json:"engine"` // mysql | postgres | redis
	Host              string     `gorm:"column:host;size:128;index;not null" json:"host"`
	Port              int        `gorm:"column:port;not null" json:"port"`
	DatabaseName      string     `gorm:"column:database_name;size:128" json:"database_name"`
	Username          string     `gorm:"column:username;size:64" json:"username"`
	EncryptedPassword string     `gorm:"column:encrypted_password;type:text" json:"-"`
	HasPassword       bool       `gorm:"-" json:"has_password"`
	GroupName         string     `gorm:"column:group_name;size:64;index;not null;default:default" json:"group_name"`
	AllowViewer       bool       `gorm:"column:allow_viewer;not null" json:"allow_viewer"`
	BlockDangerous    bool       `gorm:"column:block_dangerous;not null" json:"block_dangerous"`
	Description       string     `gorm:"column:description;size:256" json:"description"`
	LastConnectedAt   *time.Time `gorm:"column:last_connected_at" json:"last_connected_at"`
	CreatedBy         string     `gorm:"column:created_by;size:64" json:"created_by"`
	CreatedAt         time.Time  `json:"created_at"`
	UpdatedAt         time.Time  `json:"updated_at"`
}

// DBAuditLog 数据库 SQL / Redis 命令审计与拦截流水
type DBAuditLog struct {
	ID           uint      `gorm:"primaryKey" json:"id"`
	AssetID      uint      `gorm:"column:asset_id;index;not null" json:"asset_id"`
	AssetName    string    `gorm:"column:asset_name;size:128;index" json:"asset_name"`
	Engine       string    `gorm:"column:engine;size:24;index" json:"engine"`
	Host         string    `gorm:"column:host;size:128;index" json:"host"`
	DatabaseName string    `gorm:"column:database_name;size:128" json:"database_name"`
	WebUsername  string    `gorm:"column:web_username;size:64;index" json:"web_username"`
	ClientIP     string    `gorm:"column:client_ip;size:64" json:"client_ip"`
	Statement    string    `gorm:"column:statement;type:text;not null" json:"statement"`
	RiskLevel    string    `gorm:"column:risk_level;size:16;index;not null;default:NORMAL" json:"risk_level"` // NORMAL | MEDIUM | HIGH | CRITICAL
	MatchedRule  string    `gorm:"column:matched_rule;size:64;index" json:"matched_rule"`
	Action       string    `gorm:"column:action;size:16;index;not null;default:ALLOW" json:"action"` // ALLOW | ALERT | BLOCK
	DurationMs   int64     `gorm:"column:duration_ms" json:"duration_ms"`
	RowCount     int64     `gorm:"column:row_count" json:"row_count"`
	Status       string    `gorm:"column:status;size:24;index;not null;default:success" json:"status"` // success | blocked | failed
	ErrorMsg     string    `gorm:"column:error_msg;size:512" json:"error_msg"`
	ExecutedAt   time.Time `gorm:"column:executed_at;index" json:"executed_at"`
}

// K8sCluster 托管的 Kubernetes 集群（用于 Pod 容器终端录像与高危命令拦截）
type K8sCluster struct {
	ID                  uint      `gorm:"primaryKey" json:"id"`
	Name                string    `gorm:"column:name;uniqueIndex;size:128;not null" json:"name"`
	APIServer           string    `gorm:"column:api_server;size:256" json:"api_server"`
	EncryptedKubeconfig string    `gorm:"column:encrypted_kubeconfig;type:text" json:"-"`
	HasKubeconfig       bool      `gorm:"-" json:"has_kubeconfig"`
	DefaultNamespace    string    `gorm:"column:default_namespace;size:64;not null;default:default" json:"default_namespace"`
	AllowViewer         bool      `gorm:"column:allow_viewer;not null" json:"allow_viewer"`
	BlockDangerous      bool      `gorm:"column:block_dangerous;not null" json:"block_dangerous"`
	Description         string    `gorm:"column:description;size:256" json:"description"`
	CreatedBy           string    `gorm:"column:created_by;size:64" json:"created_by"`
	CreatedAt           time.Time `json:"created_at"`
	UpdatedAt           time.Time `json:"updated_at"`
}

// DesktopAsset 图形桌面资产（Windows RDP via guacd 方案A / Linux VNC 纯 Go 内置）
type DesktopAsset struct {
	ID                uint      `gorm:"primaryKey" json:"id"`
	Name              string    `gorm:"column:name;size:128;index;not null" json:"name"`
	Protocol          string    `gorm:"column:protocol;size:16;index;not null" json:"protocol"` // rdp | vnc
	Host              string    `gorm:"column:host;size:128;index;not null" json:"host"`
	Port              int       `gorm:"column:port;not null" json:"port"`
	Username          string    `gorm:"column:username;size:64" json:"username"`
	EncryptedPassword string    `gorm:"column:encrypted_password;type:text" json:"-"`
	HasPassword       bool      `gorm:"-" json:"has_password"`
	Domain            string    `gorm:"column:domain;size:64" json:"domain"`
	SecurityMode      string    `gorm:"column:security_mode;size:24;default:any" json:"security_mode"` // any | nla | tls | rdp
	GuacdAddr         string    `gorm:"column:guacd_addr;size:128" json:"guacd_addr"`
	GroupName         string    `gorm:"column:group_name;size:64;index;not null;default:default" json:"group_name"`
	AllowViewer       bool      `gorm:"column:allow_viewer;not null" json:"allow_viewer"`
	Description       string    `gorm:"column:description;size:256" json:"description"`
	CreatedBy         string    `gorm:"column:created_by;size:64" json:"created_by"`
	CreatedAt         time.Time `json:"created_at"`
	UpdatedAt         time.Time `json:"updated_at"`
}

// DesktopSession 图形桌面会话与录屏审计记录
type DesktopSession struct {
	ID             uint       `gorm:"primaryKey" json:"id"`
	SessionUID     string     `gorm:"column:session_uid;uniqueIndex;size:128;not null" json:"session_uid"`
	AssetID        uint       `gorm:"column:asset_id;index;not null" json:"asset_id"`
	AssetName      string     `gorm:"column:asset_name;size:128;index" json:"asset_name"`
	Protocol       string     `gorm:"column:protocol;size:16;index" json:"protocol"`
	Host           string     `gorm:"column:host;size:128" json:"host"`
	Port           int        `gorm:"column:port" json:"port"`
	WebUsername    string     `gorm:"column:web_username;size:64;index" json:"web_username"`
	ClientIP       string     `gorm:"column:client_ip;size:64" json:"client_ip"`
	Status         string     `gorm:"column:status;size:24;index;not null;default:active" json:"status"` // active | closed | failed
	ErrorMsg       string     `gorm:"column:error_msg;size:512" json:"error_msg"`
	RecordingPath  string     `gorm:"column:recording_path;size:512" json:"recording_path"`
	RecordingSize  int64      `gorm:"column:recording_size" json:"recording_size"`
	StorageBackend string     `gorm:"column:storage_backend;size:16;not null;default:local" json:"storage_backend"`
	StorageKey     string     `gorm:"column:storage_key;size:512" json:"storage_key"`
	StartedAt      time.Time  `gorm:"column:started_at;index" json:"started_at"`
	EndedAt        *time.Time `gorm:"column:ended_at" json:"ended_at"`
	DurationSec    float64    `gorm:"column:duration_sec" json:"duration_sec"`
}

// BatchJob 多主机批量运维作业（支持安全规则预检 + 并发下发）
type BatchJob struct {
	ID           uint       `gorm:"primaryKey" json:"id"`
	JobUID       string     `gorm:"column:job_uid;uniqueIndex;size:128;not null" json:"job_uid"`
	Name         string     `gorm:"column:name;size:128;not null" json:"name"`
	JobType      string     `gorm:"column:job_type;size:24;not null;default:command" json:"job_type"` // command | script
	Content      string     `gorm:"column:content;type:text;not null" json:"content"`
	AssetIDsJSON string     `gorm:"column:asset_ids_json;type:text" json:"asset_ids_json"`
	TotalTargets int        `gorm:"column:total_targets" json:"total_targets"`
	SuccessCount int        `gorm:"column:success_count" json:"success_count"`
	FailedCount  int        `gorm:"column:failed_count" json:"failed_count"`
	BlockedCount int        `gorm:"column:blocked_count" json:"blocked_count"`
	Status       string     `gorm:"column:status;size:24;index;not null;default:running" json:"status"` // running | completed | failed | blocked
	CreatedBy    string     `gorm:"column:created_by;size:64;index" json:"created_by"`
	StartedAt    time.Time  `gorm:"column:started_at;index" json:"started_at"`
	FinishedAt   *time.Time `gorm:"column:finished_at" json:"finished_at"`
}

// BatchJobResult 批量运维单机执行明细
type BatchJobResult struct {
	ID         uint      `gorm:"primaryKey" json:"id"`
	JobID      uint      `gorm:"column:job_id;index;not null" json:"job_id"`
	AssetID    uint      `gorm:"column:asset_id;index" json:"asset_id"`
	AssetName  string    `gorm:"column:asset_name;size:128" json:"asset_name"`
	Host       string    `gorm:"column:host;size:128" json:"host"`
	Status     string    `gorm:"column:status;size:24;index" json:"status"` // success | failed | blocked
	ExitCode   int       `gorm:"column:exit_code" json:"exit_code"`
	Stdout     string    `gorm:"column:stdout;type:text" json:"stdout"`
	Stderr     string    `gorm:"column:stderr;type:text" json:"stderr"`
	DurationMs int64     `gorm:"column:duration_ms" json:"duration_ms"`
	ExecutedAt time.Time `gorm:"column:executed_at" json:"executed_at"`
}

// CredentialRotationLog 资产密码与 SSH 密钥自动轮换审计记录
type CredentialRotationLog struct {
	ID           uint      `gorm:"primaryKey" json:"id"`
	AssetID      uint      `gorm:"column:asset_id;index;not null" json:"asset_id"`
	AssetName    string    `gorm:"column:asset_name;size:128" json:"asset_name"`
	Host         string    `gorm:"column:host;size:128" json:"host"`
	RemoteUser   string    `gorm:"column:remote_user;size:64" json:"remote_user"`
	RotationType string    `gorm:"column:rotation_type;size:24;index" json:"rotation_type"` // password | ssh_key
	Status       string    `gorm:"column:status;size:24;index" json:"status"`               // success | failed
	Message      string    `gorm:"column:message;size:512" json:"message"`
	ExecutedBy   string    `gorm:"column:executed_by;size:64" json:"executed_by"`
	ExecutedAt   time.Time `gorm:"column:executed_at;index" json:"executed_at"`
}

type DBAuditQuery struct {
	Q           string
	AssetID     *uint
	Engine      string
	Action      string
	Status      string
	WebUsername string
	Page        int
	PageSize    int
}
