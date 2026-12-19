package store

import "time"

// ==================== Phase 2: 细粒度 RBAC、用户组、个人 SSH 公钥、MFA 与 SSO 模型 ====================

type UserGroup struct {
	ID          uint      `gorm:"primaryKey" json:"id"`
	Name        string    `gorm:"column:name;uniqueIndex;size:64;not null" json:"name"`
	Description string    `gorm:"column:description;size:256" json:"description"`
	MemberIDs   []uint    `gorm:"-" json:"member_ids,omitempty"`
	MemberCount int64     `gorm:"-" json:"member_count"`
	CreatedBy   string    `gorm:"column:created_by;size:64" json:"created_by"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

type UserGroupMember struct {
	ID        uint      `gorm:"primaryKey" json:"id"`
	GroupID   uint      `gorm:"column:group_id;uniqueIndex:idx_group_user;not null" json:"group_id"`
	UserID    uint      `gorm:"column:user_id;uniqueIndex:idx_group_user;index;not null" json:"user_id"`
	CreatedAt time.Time `json:"created_at"`
}

// UserSSHKey 平台用户的个人 SSH 公钥（用于免密登录 :2222 原生 SSH 网关）
type UserSSHKey struct {
	ID          uint       `gorm:"primaryKey" json:"id"`
	UserID      uint       `gorm:"column:user_id;index;not null" json:"user_id"`
	Username    string     `gorm:"-" json:"username,omitempty"`
	Name        string     `gorm:"column:name;size:128;not null" json:"name"`
	KeyType     string     `gorm:"column:key_type;size:64;not null" json:"key_type"`
	PublicKey   string     `gorm:"column:public_key;type:text;not null" json:"public_key"`
	Fingerprint string     `gorm:"column:fingerprint;uniqueIndex;size:128;not null" json:"fingerprint"`
	LastUsedAt  *time.Time `gorm:"column:last_used_at" json:"last_used_at"`
	CreatedAt   time.Time  `json:"created_at"`
}

// AccessPolicy 细粒度资产访问授权规则（支持用户/用户组 ↔ 单资产/资产分组 + 有效期 + SFTP 细粒度动作权限）
type AccessPolicy struct {
	ID                uint       `gorm:"primaryKey" json:"id"`
	Name              string     `gorm:"column:name;size:128;not null" json:"name"`
	Enabled           bool       `gorm:"column:enabled;not null" json:"enabled"`
	UserID            *uint      `gorm:"column:user_id;index" json:"user_id"`
	UserGroupID       *uint      `gorm:"column:user_group_id;index" json:"user_group_id"`
	AssetID           *uint      `gorm:"column:asset_id;index" json:"asset_id"`
	AssetGroup        string     `gorm:"column:asset_group;size:64;index" json:"asset_group"` // 空表示按 AssetID，"*" 表示全部资产分组
	AllowSSH          bool       `gorm:"column:allow_ssh;not null" json:"allow_ssh"`
	AllowSFTPUpload   bool       `gorm:"column:allow_sftp_upload;not null" json:"allow_sftp_upload"`
	AllowSFTPDownload bool       `gorm:"column:allow_sftp_download;not null" json:"allow_sftp_download"`
	AllowSFTPDelete   bool       `gorm:"column:allow_sftp_delete;not null" json:"allow_sftp_delete"`
	ForceBlockDanger  bool       `gorm:"column:force_block_danger;not null" json:"force_block_danger"`
	StartsAt          *time.Time `gorm:"column:starts_at" json:"starts_at"`
	ExpiresAt         *time.Time `gorm:"column:expires_at;index" json:"expires_at"`
	Comment           string     `gorm:"column:comment;size:256" json:"comment"`
	CreatedBy         string     `gorm:"column:created_by;size:64" json:"created_by"`
	CreatedAt         time.Time  `json:"created_at"`
	UpdatedAt         time.Time  `json:"updated_at"`

	// 展示辅助字段（不落库）
	Username      string `gorm:"-" json:"username,omitempty"`
	UserGroupName string `gorm:"-" json:"user_group_name,omitempty"`
	AssetName     string `gorm:"-" json:"asset_name,omitempty"`
	ActiveNow     bool   `gorm:"-" json:"active_now"`
}

// EffectiveAssetPerms 计算后的用户对指定资产的有效权限集合
type EffectiveAssetPerms struct {
	Allowed           bool `json:"allowed"`
	AllowSSH          bool `json:"allow_ssh"`
	AllowSFTPUpload   bool `json:"allow_sftp_upload"`
	AllowSFTPDownload bool `json:"allow_sftp_download"`
	AllowSFTPDelete   bool `json:"allow_sftp_delete"`
	ForceBlockDanger  bool `json:"force_block_danger"`
}

// AuthSecuritySettings 全局认证安全策略（MFA 强制要求、LDAP 与 OIDC 配置）
type AuthSecuritySettings struct {
	RequireMFAAll     bool       `json:"require_mfa_all"`
	RequireMFAGateway bool       `json:"require_mfa_gateway"`
	LDAP              LDAPConfig `json:"ldap"`
	OIDC              OIDCConfig `json:"oidc"`
}

type LDAPConfig struct {
	Enabled         bool   `json:"enabled"`
	URL             string `json:"url"` // ldap://10.0.0.5:389 or ldaps://10.0.0.5:636
	StartTLS        bool   `json:"start_tls"`
	SkipTLSVerify   bool   `json:"skip_tls_verify"`
	BindDN          string `json:"bind_dn"`
	BindPasswordEnc string `json:"-"` // AES-256-GCM 密文
	HasBindPassword bool   `json:"has_bind_password"`
	BaseDN          string `json:"base_dn"`
	UserFilter      string `json:"user_filter"` // 如 (uid=%s) 或 (sAMAccountName=%s)
	DisplayAttr     string `json:"display_attr"`
	AdminGroupDN    string `json:"admin_group_dn"` // 属于该组 DN 的成员自动授予 admin，否则 viewer
}

type OIDCConfig struct {
	Enabled         bool   `json:"enabled"`
	ProviderPreset  string `json:"provider_preset"` // okta | entra | google | auth0 | keycloak | custom
	ProviderName    string `json:"provider_name"`   // 展示名，如 "Okta SSO / Microsoft Entra ID"
	IssuerURL       string `json:"issuer_url"`      // 支持 /.well-known/openid-configuration 自动发现
	AuthURL         string `json:"auth_url"`
	TokenURL        string `json:"token_url"`
	UserInfoURL     string `json:"userinfo_url"`
	ClientID        string `json:"client_id"`
	ClientSecretEnc string `json:"-"` // AES-256-GCM 密文
	HasClientSecret bool   `json:"has_client_secret"`
	RedirectURL     string `json:"redirect_url"`
	Scopes          string `json:"scopes"`            // 默认 "openid profile email"
	UsernameClaim   string `json:"username_claim"`    // 默认 "preferred_username"
	DisplayClaim    string `json:"display_claim"`     // 默认 "name"
	AdminGroupClaim string `json:"admin_group_claim"` // 默认 "groups"
	AdminGroupValue string `json:"admin_group_value"` // 支持逗号分隔多个管理员组名
	SyncGroups      bool   `json:"sync_groups"`       // 登录时自动将 IdP groups claim 同步至平台 RBAC 用户组
}
