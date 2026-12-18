package store

import "time"

// ==================== Phase 4: WireGuard 零信任 VPN 网关、ACL 防火墙与流审计模型 ====================

// WGServerConfig WireGuard 服务端核心配置（持久化于 system_settings）
type WGServerConfig struct {
	Enabled             bool   `json:"enabled"`
	InterfaceName       string `json:"interface_name"` // 默认 wg0
	ListenPort          int    `json:"listen_port"`    // 默认 51820
	SubnetCIDR          string `json:"subnet_cidr"`    // 如 10.88.0.0/24
	ServerVPNIP         string `json:"server_vpn_ip"`  // 如 10.88.0.1
	PublicEndpoint      string `json:"public_endpoint"` // 如 vpn.example.com:51820
	DNS                 string `json:"dns"`             // 可选，如 223.5.5.5
	AllowedCIDRs        string `json:"allowed_cidrs"`   // 下发给客户端的路由段，如 10.88.0.0/24,10.0.0.0/8
	PrivateKeyEnc       string `json:"-"`               // AES-256-GCM 密文，严禁对外暴露
	PublicKey           string `json:"public_key"`
	EnforceBastionOnly  bool   `json:"enforce_bastion_only"` // 零信任默认开启：未放行 ACL 时仅允许访问堡垒机端口
	BastionPorts        string `json:"bastion_ports"`        // 默认 "8080,2222"
	AutoApplyKernel     bool   `json:"auto_apply_kernel"`    // 具备 root/CAP_NET_ADMIN 时自动下发 wg0 + nftables
	KernelSynced        bool   `json:"kernel_synced"`
	KernelStatusMessage string `json:"kernel_status_message"`
}

// WGPeer 绑定平台账号的 WireGuard 客户端设备（服务端仅保存公钥与加密 PSK，不存客户端私钥）
type WGPeer struct {
	ID              uint       `gorm:"primaryKey" json:"id"`
	UserID          uint       `gorm:"column:user_id;index;not null" json:"user_id"`
	Username        string     `gorm:"column:username;size:64;index;not null" json:"username"`
	DeviceName      string     `gorm:"column:device_name;size:128;not null" json:"device_name"`
	VPNIP           string     `gorm:"column:vpn_ip;uniqueIndex;size:64;not null" json:"vpn_ip"` // 固定 /32 IP，如 10.88.0.2
	PublicKey       string     `gorm:"column:public_key;uniqueIndex;size:128;not null" json:"public_key"`
	PresharedKeyEnc string     `gorm:"column:preshared_key_enc;type:text" json:"-"`
	Enabled         bool       `gorm:"column:enabled;not null" json:"enabled"`
	ExpiresAt       *time.Time `gorm:"column:expires_at;index" json:"expires_at"`
	LastEndpoint    string     `gorm:"column:last_endpoint;size:64" json:"last_endpoint"`
	LastHandshakeAt *time.Time `gorm:"column:last_handshake_at" json:"last_handshake_at"`
	RxBytes         int64      `gorm:"column:rx_bytes" json:"rx_bytes"`
	TxBytes         int64      `gorm:"column:tx_bytes" json:"tx_bytes"`
	Online          bool       `gorm:"-" json:"online"`
	CreatedBy       string     `gorm:"column:created_by;size:64" json:"created_by"`
	CreatedAt       time.Time  `json:"created_at"`
	UpdatedAt       time.Time  `json:"updated_at"`
}

// WGACLRule WireGuard L3/L4 零信任访问控制规则（防止 VPN 接入后任意横向移动）
type WGACLRule struct {
	ID          uint      `gorm:"primaryKey" json:"id"`
	Name        string    `gorm:"column:name;size:128;not null" json:"name"`
	Priority    int       `gorm:"column:priority;index;not null;default:100" json:"priority"` // 数字越小优先级越高
	Enabled     bool      `gorm:"column:enabled;not null" json:"enabled"`
	SubjectType string    `gorm:"column:subject_type;size:24;not null" json:"subject_type"` // all | user | group | peer
	SubjectVal  string    `gorm:"column:subject_val;size:128;index" json:"subject_val"`     // username / group_id / peer_id / "*"
	DstCIDR     string    `gorm:"column:dst_cidr;size:64;not null" json:"dst_cidr"`         // 如 10.0.12.0/24 或 10.0.12.11/32
	Protocol    string    `gorm:"column:protocol;size:16;not null;default:tcp" json:"protocol"` // tcp | udp | icmp | any
	PortRange   string    `gorm:"column:port_range;size:32;not null;default:*" json:"port_range"` // 如 "22" / "80,443" / "3000-3100" / "*"
	Action      string    `gorm:"column:action;size:16;not null;default:ALLOW" json:"action"` // ALLOW | DENY
	Comment     string    `gorm:"column:comment;size:256" json:"comment"`
	CreatedBy   string    `gorm:"column:created_by;size:64" json:"created_by"`
	CreatedAt   time.Time `json:"created_at"`
}

// WGFlowLog WireGuard L3/L4 访问流审计日志（支持与 SSH / eBPF TTY / RDP 录像一键关联回放）
type WGFlowLog struct {
	ID                uint      `gorm:"primaryKey" json:"id"`
	PeerID            uint      `gorm:"column:peer_id;index" json:"peer_id"`
	Username          string    `gorm:"column:username;size:64;index" json:"username"`
	DeviceName        string    `gorm:"column:device_name;size:128" json:"device_name"`
	VPNIP             string    `gorm:"column:vpn_ip;size:64;index;not null" json:"vpn_ip"`
	DstIP             string    `gorm:"column:dst_ip;size:64;index;not null" json:"dst_ip"`
	DstPort           int       `gorm:"column:dst_port;index" json:"dst_port"`
	Protocol          string    `gorm:"column:protocol;size:16;index" json:"protocol"`
	BytesSent         int64     `gorm:"column:bytes_sent" json:"bytes_sent"`
	BytesRecv         int64     `gorm:"column:bytes_recv" json:"bytes_recv"`
	Action            string    `gorm:"column:action;size:16;index;not null;default:ALLOW" json:"action"` // ALLOW | BLOCK
	MatchedRule       string    `gorm:"column:matched_rule;size:128" json:"matched_rule"`
	LinkedSessionType string    `gorm:"column:linked_session_type;size:24;index" json:"linked_session_type"` // ssh | tty | desktop | ""
	LinkedSessionID   *uint     `gorm:"column:linked_session_id;index" json:"linked_session_id"`
	OccurredAt        time.Time `gorm:"column:occurred_at;index" json:"occurred_at"`
}

type WGFlowQuery struct {
	Q        string
	Username string
	VPNIP    string
	DstIP    string
	Action   string
	Page     int
	PageSize int
}
