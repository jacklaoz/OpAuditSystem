package web

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"op-audit/internal/security"
	"op-audit/internal/store"

	"github.com/gin-gonic/gin"
)

func (s *Server) registerSIEMRoutes(admin *gin.RouterGroup) {
	admin.GET("/siem/config", s.handleGetSIEMConfig)
	admin.PUT("/siem/config", s.handleUpdateSIEMConfig)
	admin.POST("/siem/test", s.handleTestSIEM)
}

func (s *Server) handleGetSIEMConfig(c *gin.Context) {
	cfg := s.opts.Store.GetSIEMConfig()
	stats := map[string]any{}
	if s.siemExp != nil {
		for k, v := range s.siemExp.StatsSnapshot() {
			stats[k] = gin.H{"ok": v.OK, "error": v.Error}
		}
	}
	notifyStats := map[string]any{}
	if s.notifier != nil {
		for k, v := range s.notifier.StatsSnapshot() {
			notifyStats[k] = gin.H{"ok": v.OK, "error": v.Error}
		}
	}
	c.JSON(http.StatusOK, gin.H{
		"config":                    cfg,
		"stats":                     stats,
		"notify_stats":              notifyStats,
		"prometheus_endpoint":       "/metrics",
		"prometheus_token_required": strings.TrimSpace(s.opts.MetricsToken) != "",
	})
}

func (s *Server) handleUpdateSIEMConfig(c *gin.Context) {
	var req struct {
		Syslog *store.SIEMSyslogConfig `json:"syslog"`
		Splunk *struct {
			store.SIEMSplunkConfig
			Token      string `json:"token"`
			ClearToken bool   `json:"clear_token"`
		} `json:"splunk"`
		Datadog *struct {
			store.SIEMDatadogConfig
			APIKey      string `json:"api_key"`
			ClearAPIKey bool   `json:"clear_api_key"`
		} `json:"datadog"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "SIEM 配置格式错误"})
		return
	}

	cur := s.opts.Store.GetSIEMConfig()
	vKey, err := s.opts.Store.GetOrCreateSSHVaultKey()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	if req.Syslog != nil {
		proto := strings.ToLower(strings.TrimSpace(req.Syslog.Protocol))
		if proto == "" {
			proto = "tcp"
		}
		if proto != "tcp" && proto != "tls" && proto != "udp" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "syslog protocol 必须为 tcp / tls / udp"})
			return
		}
		format := strings.ToLower(strings.TrimSpace(req.Syslog.Format))
		if format == "" {
			format = "cef"
		}
		if format != "cef" && format != "json" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "syslog format 必须为 cef 或 json"})
			return
		}
		req.Syslog.Protocol = proto
		req.Syslog.Format = format
		req.Syslog.Address = strings.TrimSpace(req.Syslog.Address)
		req.Syslog.MinSeverity = strings.ToUpper(strings.TrimSpace(req.Syslog.MinSeverity))
		cur.Syslog = *req.Syslog
	}

	if req.Splunk != nil {
		ep := strings.TrimSpace(req.Splunk.Endpoint)
		if ep != "" && !strings.HasPrefix(ep, "http://") && !strings.HasPrefix(ep, "https://") {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Splunk HEC endpoint 必须以 http:// 或 https:// 开头"})
			return
		}
		prevEnc := cur.Splunk.TokenEnc
		cur.Splunk = req.Splunk.SIEMSplunkConfig
		cur.Splunk.Endpoint = ep
		cur.Splunk.MinSeverity = strings.ToUpper(strings.TrimSpace(req.Splunk.MinSeverity))
		cur.Splunk.TokenEnc = prevEnc
		if req.Splunk.ClearToken {
			cur.Splunk.TokenEnc = ""
		} else if tok := strings.TrimSpace(req.Splunk.Token); tok != "" {
			enc, encErr := security.EncryptSecret(vKey, tok)
			if encErr != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"error": "加密 Splunk Token 失败"})
				return
			}
			cur.Splunk.TokenEnc = enc
		}
		cur.Splunk.HasToken = cur.Splunk.TokenEnc != ""
	}

	if req.Datadog != nil {
		ep := strings.TrimSpace(req.Datadog.Endpoint)
		if ep != "" && !strings.HasPrefix(ep, "http://") && !strings.HasPrefix(ep, "https://") {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Datadog 自定义 endpoint 必须以 http:// 或 https:// 开头"})
			return
		}
		prevEnc := cur.Datadog.APIKeyEnc
		cur.Datadog = req.Datadog.SIEMDatadogConfig
		cur.Datadog.Endpoint = ep
		cur.Datadog.Site = strings.TrimSpace(req.Datadog.Site)
		cur.Datadog.MinSeverity = strings.ToUpper(strings.TrimSpace(req.Datadog.MinSeverity))
		cur.Datadog.APIKeyEnc = prevEnc
		if req.Datadog.ClearAPIKey {
			cur.Datadog.APIKeyEnc = ""
		} else if ak := strings.TrimSpace(req.Datadog.APIKey); ak != "" {
			enc, encErr := security.EncryptSecret(vKey, ak)
			if encErr != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"error": "加密 Datadog API Key 失败"})
				return
			}
			cur.Datadog.APIKeyEnc = enc
		}
		cur.Datadog.HasAPIKey = cur.Datadog.APIKeyEnc != ""
	}

	if err := s.opts.Store.SaveSIEMConfig(cur); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	u := currentUser(c)
	s.opts.Store.RecordOpLog(u.ID, u.Username, u.Role, "SIEM_CONFIG_UPDATE", "siem",
		fmt.Sprintf("syslog=%v splunk=%v datadog=%v", cur.Syslog.Enabled, cur.Splunk.Enabled, cur.Datadog.Enabled), c.ClientIP(), "success")
	c.JSON(http.StatusOK, gin.H{"config": s.opts.Store.GetSIEMConfig()})
}

func (s *Server) handleTestSIEM(c *gin.Context) {
	if s.siemExp == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "SIEM 导出器未初始化"})
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 10*time.Second)
	defer cancel()
	results := s.siemExp.TestAll(ctx)
	c.JSON(http.StatusOK, gin.H{"results": results})
}
