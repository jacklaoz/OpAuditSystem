package store

import (
	"encoding/json"
	"strings"
	"time"
)

const SettingSIEMConfig = "siem_config"

type SIEMSyslogConfig struct {
	Enabled       bool   `json:"enabled"`
	Protocol      string `json:"protocol"` // tcp | tls | udp
	Address       string `json:"address"`  // host:port (e.g. siem.corp.com:6514)
	Format        string `json:"format"`   // cef | json
	SkipTLSVerify bool   `json:"skip_tls_verify"`
	MinSeverity   string `json:"min_severity"` // LOW | MEDIUM | HIGH | CRITICAL
}

type SIEMSplunkConfig struct {
	Enabled       bool   `json:"enabled"`
	Endpoint      string `json:"endpoint"` // https://splunk.corp.com:8088/services/collector/event
	TokenEnc      string `json:"-"`        // AES-256-GCM 密文
	HasToken      bool   `json:"has_token"`
	Index         string `json:"index"`
	Source        string `json:"source"`
	Sourcetype    string `json:"sourcetype"`
	SkipTLSVerify bool   `json:"skip_tls_verify"`
	MinSeverity   string `json:"min_severity"`
}

type SIEMDatadogConfig struct {
	Enabled     bool   `json:"enabled"`
	Site        string `json:"site"`     // datadoghq.com | datadoghq.eu | us3.datadoghq.com | us5.datadoghq.com | custom
	Endpoint    string `json:"endpoint"` // 可选自定义覆盖 URL
	APIKeyEnc   string `json:"-"`        // AES-256-GCM 密文
	HasAPIKey   bool   `json:"has_api_key"`
	Service     string `json:"service"`
	Env         string `json:"env"`
	Tags        string `json:"tags"`
	MinSeverity string `json:"min_severity"`
}

type SIEMConfig struct {
	Syslog  SIEMSyslogConfig  `json:"syslog"`
	Splunk  SIEMSplunkConfig  `json:"splunk"`
	Datadog SIEMDatadogConfig `json:"datadog"`
}

// persistSIEMConfig 含密文字段的内部落盘结构（对外 JSON 永不返回密文或明文 Token）
type persistSIEMConfig struct {
	Syslog  SIEMSyslogConfig `json:"syslog"`
	Splunk  struct {
		SIEMSplunkConfig
		TokenEnc string `json:"token_enc,omitempty"`
	} `json:"splunk"`
	Datadog struct {
		SIEMDatadogConfig
		APIKeyEnc string `json:"api_key_enc,omitempty"`
	} `json:"datadog"`
}

func defaultSIEMConfig() SIEMConfig {
	return SIEMConfig{
		Syslog: SIEMSyslogConfig{
			Protocol:    "tcp",
			Format:      "cef",
			MinSeverity: "LOW",
		},
		Splunk: SIEMSplunkConfig{
			Source:      "op-audit",
			Sourcetype:  "op_audit:security",
			MinSeverity: "LOW",
		},
		Datadog: SIEMDatadogConfig{
			Site:        "datadoghq.com",
			Service:     "op-audit",
			Env:         "prod",
			MinSeverity: "LOW",
		},
	}
}

func (s *Store) GetSIEMConfig() SIEMConfig {
	def := defaultSIEMConfig()
	if s == nil {
		return def
	}
	var setting SystemSetting
	if err := s.db.First(&setting, "`key` = ?", SettingSIEMConfig).Error; err != nil || strings.TrimSpace(setting.Value) == "" {
		return def
	}
	var p persistSIEMConfig
	if err := json.Unmarshal([]byte(setting.Value), &p); err != nil {
		return def
	}
	cfg := SIEMConfig{
		Syslog:  p.Syslog,
		Splunk:  p.Splunk.SIEMSplunkConfig,
		Datadog: p.Datadog.SIEMDatadogConfig,
	}
	cfg.Splunk.TokenEnc = p.Splunk.TokenEnc
	cfg.Splunk.HasToken = strings.TrimSpace(p.Splunk.TokenEnc) != ""
	cfg.Datadog.APIKeyEnc = p.Datadog.APIKeyEnc
	cfg.Datadog.HasAPIKey = strings.TrimSpace(p.Datadog.APIKeyEnc) != ""

	if cfg.Syslog.Protocol == "" {
		cfg.Syslog.Protocol = "tcp"
	}
	if cfg.Syslog.Format == "" {
		cfg.Syslog.Format = "cef"
	}
	if cfg.Splunk.Source == "" {
		cfg.Splunk.Source = "op-audit"
	}
	if cfg.Splunk.Sourcetype == "" {
		cfg.Splunk.Sourcetype = "op_audit:security"
	}
	if cfg.Datadog.Site == "" {
		cfg.Datadog.Site = "datadoghq.com"
	}
	if cfg.Datadog.Service == "" {
		cfg.Datadog.Service = "op-audit"
	}
	if cfg.Datadog.Env == "" {
		cfg.Datadog.Env = "prod"
	}
	return cfg
}

func (s *Store) SaveSIEMConfig(cfg SIEMConfig) error {
	var p persistSIEMConfig
	p.Syslog = cfg.Syslog
	p.Splunk.SIEMSplunkConfig = cfg.Splunk
	p.Splunk.TokenEnc = cfg.Splunk.TokenEnc
	p.Splunk.HasToken = strings.TrimSpace(cfg.Splunk.TokenEnc) != ""
	p.Datadog.SIEMDatadogConfig = cfg.Datadog
	p.Datadog.APIKeyEnc = cfg.Datadog.APIKeyEnc
	p.Datadog.HasAPIKey = strings.TrimSpace(cfg.Datadog.APIKeyEnc) != ""
	b, err := json.Marshal(p)
	if err != nil {
		return err
	}
	return s.db.Save(&SystemSetting{
		Key:       SettingSIEMConfig,
		Value:     string(b),
		UpdatedAt: time.Now(),
	}).Error
}

// PrometheusCounts 为 /metrics 端点汇总轻量核心运行指标
type PrometheusCounts struct {
	AgentsTotal           int64
	AgentsOnline          int64
	AgentsLSMExecActive   int64
	AgentsLSMVFSActive    int64
	EventsBlocked         int64
	EventsAlert           int64
	EventsCritical        int64
	EventsOpen            int64
	TTYSessionsTotal      int64
	TTYSessionsActive     int64
	RecordingStorageBytes int64
	SSHSessionsTotal      int64
	SSHSessionsActive     int64
	SSHCommandsTotal      int64
	SSHAssetsTotal        int64
	DBAuditLogsTotal      int64
	DBAssetsTotal         int64
	WGPeersTotal          int64
	WGPeersOnline         int64
	UsersTotal            int64
}

func (s *Store) GetPrometheusCounts() PrometheusCounts {
	var c PrometheusCounts
	if s == nil {
		return c
	}

	if agents, err := s.ListAgents(AgentQuery{}); err == nil {
		c.AgentsTotal = int64(len(agents))
		for _, ag := range agents {
			if ag.Status == AgentStatusOnline {
				c.AgentsOnline++
				if ag.LSMExecActive {
					c.AgentsLSMExecActive++
				}
				if ag.LSMVFSActive {
					c.AgentsLSMVFSActive++
				}
			}
		}
	}

	_ = s.db.Model(&AuditEvent{}).Where("event_type = ?", "BLOCKED").Count(&c.EventsBlocked).Error
	_ = s.db.Model(&AuditEvent{}).Where("event_type = ?", "ALERT").Count(&c.EventsAlert).Error
	_ = s.db.Model(&AuditEvent{}).Where("severity = ?", "CRITICAL").Count(&c.EventsCritical).Error
	_ = s.db.Model(&AuditEvent{}).Where("status = ? AND event_type IN ?", EventStatusOpen, []string{"BLOCKED", "ALERT"}).Count(&c.EventsOpen).Error

	_ = s.db.Model(&TTYSession{}).Count(&c.TTYSessionsTotal).Error
	_ = s.db.Model(&TTYSession{}).Where("status = ?", SessionStatusActive).Count(&c.TTYSessionsActive).Error
	var ttySum, sshSum struct{ Total int64 }
	_ = s.db.Model(&TTYSession{}).Select("COALESCE(SUM(file_size), 0) as total").Scan(&ttySum).Error
	_ = s.db.Model(&SSHSession{}).Select("COALESCE(SUM(file_size), 0) as total").Scan(&sshSum).Error
	c.RecordingStorageBytes = ttySum.Total + sshSum.Total

	_ = s.db.Model(&SSHSession{}).Count(&c.SSHSessionsTotal).Error
	_ = s.db.Model(&SSHSession{}).Where("status = ?", SessionStatusActive).Count(&c.SSHSessionsActive).Error
	_ = s.db.Model(&SSHCommandLog{}).Count(&c.SSHCommandsTotal).Error
	_ = s.db.Model(&SSHAsset{}).Count(&c.SSHAssetsTotal).Error

	_ = s.db.Model(&DBAuditLog{}).Count(&c.DBAuditLogsTotal).Error
	_ = s.db.Model(&DBAsset{}).Count(&c.DBAssetsTotal).Error

	if peers, err := s.ListWGPeers(0, true); err == nil {
		c.WGPeersTotal = int64(len(peers))
		for _, p := range peers {
			if p.Online {
				c.WGPeersOnline++
			}
		}
	}

	_ = s.db.Model(&User{}).Count(&c.UsersTotal).Error
	return c
}
