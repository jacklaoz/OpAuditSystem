package web

import (
	"bytes"
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"op-audit/internal/notify"
	"op-audit/internal/sshbastion"
	"op-audit/internal/store"

	"github.com/gin-gonic/gin"
)

const maxSFTPUploadBytes = 100 << 20 // 100 MB

func (s *Server) registerSSHExtraRoutes(authed, admin *gin.RouterGroup) {
	// WebSSH 水印配置与 :2222 原生 SSH 网关信息
	authed.GET("/ssh/settings", s.handleGetSSHSettings)
	admin.PUT("/ssh/settings", s.handleUpdateSSHSettings)

	// SFTP 在线文件管理器（复用当前活跃 WebSSH 会话底层 SSH 隧道）
	authed.GET("/ssh/sftp/:uid/list", s.handleSFTPList)
	authed.POST("/ssh/sftp/:uid/upload", s.handleSFTPUpload)
	authed.GET("/ssh/sftp/:uid/download", s.handleSFTPDownload)
	authed.POST("/ssh/sftp/:uid/mkdir", s.handleSFTPMkdir)
	authed.DELETE("/ssh/sftp/:uid/remove", s.handleSFTPRemove)
	authed.POST("/ssh/sftp/:uid/rename", s.handleSFTPRename)

	// SFTP 文件传输审计流水与导出
	authed.GET("/ssh/files", s.handleListSSHFiles)
	authed.GET("/ssh/files/export", s.handleExportSSHFiles)

	// 实时外部告警通知渠道（飞书 / 钉钉 / 企业微信 / 通用 Webhook）
	admin.GET("/notify/channels", s.handleListNotifyChannels)
	admin.POST("/notify/channels", s.handleCreateNotifyChannel)
	admin.PUT("/notify/channels/:id", s.handleUpdateNotifyChannel)
	admin.DELETE("/notify/channels/:id", s.handleDeleteNotifyChannel)
	admin.POST("/notify/channels/:id/test", s.handleTestNotifyChannel)
}

// ==================== SSH 水印配置 & 原生 :2222 网关信息 ====================

func (s *Server) handleGetSSHSettings(c *gin.Context) {
	cfg := s.opts.Store.GetSSHSettings()
	gwAddr := s.SSHGatewayAddr()
	gwPort := 0
	if gwAddr != "" {
		if idx := strings.LastIndex(gwAddr, ":"); idx >= 0 {
			if p, err := strconv.Atoi(gwAddr[idx+1:]); err == nil {
				gwPort = p
			}
		}
	}
	var onlineTunnels []string
	if s.tunnelHub != nil {
		onlineTunnels = s.tunnelHub.OnlineAgentIDs()
	}
	c.JSON(http.StatusOK, gin.H{
		"settings":        cfg,
		"gateway_enabled": gwAddr != "",
		"gateway_addr":    gwAddr,
		"gateway_port":    gwPort,
		"client_ip":       c.ClientIP(),
		"online_tunnels":  onlineTunnels,
	})
}

func (s *Server) handleUpdateSSHSettings(c *gin.Context) {
	var req store.SSHSettings
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "参数格式错误"})
		return
	}
	req.WatermarkText = strings.TrimSpace(req.WatermarkText)
	if len(req.WatermarkText) > 64 {
		req.WatermarkText = req.WatermarkText[:64]
	}
	if err := s.opts.Store.SaveSSHSettings(req); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	u := currentUser(c)
	s.opts.Store.RecordOpLog(u.ID, u.Username, u.Role, "SSH_SETTINGS_UPDATE", "ssh_settings",
		fmt.Sprintf("更新 WebSSH 终端配置: watermark=%v text=%q", req.WatermarkEnabled, req.WatermarkText),
		c.ClientIP(), "success")
	c.JSON(http.StatusOK, gin.H{"settings": req})
}

// ==================== SFTP 在线文件管理器接口 ====================

func mapSFTPErrStatus(err error) int {
	switch {
	case errors.Is(err, store.ErrNotFound):
		return http.StatusNotFound
	case errors.Is(err, sshbastion.ErrSFTPForbidden), errors.Is(err, sshbastion.ErrCriticalPathProtected):
		return http.StatusForbidden
	default:
		return http.StatusBadRequest
	}
}

func (s *Server) handleSFTPList(c *gin.Context) {
	if s.sshMgr == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "WebSSH 模块未启用"})
		return
	}
	u := currentUser(c)
	uid := strings.TrimSpace(c.Param("uid"))
	cwd, entries, err := s.sshMgr.SFTPList(uid, u.ID, u.Role == store.RoleAdmin, c.Query("path"))
	if err != nil {
		c.JSON(mapSFTPErrStatus(err), gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"path": cwd, "items": entries})
}

func (s *Server) handleSFTPUpload(c *gin.Context) {
	if s.sshMgr == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "WebSSH 模块未启用"})
		return
	}
	u := currentUser(c)
	uid := strings.TrimSpace(c.Param("uid"))
	dir := strings.TrimSpace(c.Query("dir"))
	if dir == "" {
		dir = strings.TrimSpace(c.PostForm("dir"))
	}

	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxSFTPUploadBytes+1024*1024)
	fh, err := c.FormFile("file")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请上传有效文件（单文件最大 100MB）: " + err.Error()})
		return
	}
	f, err := fh.Open()
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	defer f.Close()

	fullPath, written, sha, err := s.sshMgr.SFTPUpload(uid, u.ID, u.Role == store.RoleAdmin, dir, fh.Filename, f)
	if err != nil {
		c.JSON(mapSFTPErrStatus(err), gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"ok":     true,
		"path":   fullPath,
		"size":   written,
		"sha256": sha,
	})
}

func (s *Server) handleSFTPDownload(c *gin.Context) {
	if s.sshMgr == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "WebSSH 模块未启用"})
		return
	}
	u := currentUser(c)
	uid := strings.TrimSpace(c.Param("uid"))
	filePath := strings.TrimSpace(c.Query("path"))
	if filePath == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "path 不能为空"})
		return
	}
	rc, name, size, finalize, err := s.sshMgr.SFTPDownload(uid, u.ID, u.Role == store.RoleAdmin, filePath)
	if err != nil {
		c.JSON(mapSFTPErrStatus(err), gin.H{"error": err.Error()})
		return
	}
	defer rc.Close()

	c.Header("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, name))
	c.Header("Content-Type", "application/octet-stream")
	if size >= 0 {
		c.Header("Content-Length", strconv.FormatInt(size, 10))
	}
	n, copyErr := io.Copy(c.Writer, rc)
	if finalize != nil {
		finalize(n, copyErr)
	}
}

func (s *Server) handleSFTPMkdir(c *gin.Context) {
	if s.sshMgr == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "WebSSH 模块未启用"})
		return
	}
	var req struct {
		Path string `json:"path" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请提供新建目录路径"})
		return
	}
	u := currentUser(c)
	if err := s.sshMgr.SFTPMkdir(strings.TrimSpace(c.Param("uid")), u.ID, u.Role == store.RoleAdmin, req.Path); err != nil {
		c.JSON(mapSFTPErrStatus(err), gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) handleSFTPRemove(c *gin.Context) {
	if s.sshMgr == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "WebSSH 模块未启用"})
		return
	}
	target := strings.TrimSpace(c.Query("path"))
	if target == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "path 不能为空"})
		return
	}
	u := currentUser(c)
	if err := s.sshMgr.SFTPRemove(strings.TrimSpace(c.Param("uid")), u.ID, u.Role == store.RoleAdmin, target); err != nil {
		c.JSON(mapSFTPErrStatus(err), gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) handleSFTPRename(c *gin.Context) {
	if s.sshMgr == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "WebSSH 模块未启用"})
		return
	}
	var req struct {
		OldPath string `json:"old_path" binding:"required"`
		NewPath string `json:"new_path" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "old_path 与 new_path 不能为空"})
		return
	}
	u := currentUser(c)
	if err := s.sshMgr.SFTPRename(strings.TrimSpace(c.Param("uid")), u.ID, u.Role == store.RoleAdmin, req.OldPath, req.NewPath); err != nil {
		c.JSON(mapSFTPErrStatus(err), gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// ==================== SFTP 文件传输审计查询与导出 ====================

func (s *Server) parseSSHFileQuery(c *gin.Context) store.SSHFileQuery {
	q := store.SSHFileQuery{
		Q:           c.Query("q"),
		WebUsername: c.Query("web_username"),
		Action:      c.Query("action"),
		Status:      c.Query("status"),
		Page:        parseIntQuery(c, "page", 1),
		PageSize:    parseIntQuery(c, "page_size", 30),
	}
	if v := c.Query("session_id"); v != "" {
		if sid, err := strconv.ParseUint(v, 10, 64); err == nil {
			su := uint(sid)
			q.SessionID = &su
		}
	}
	return q
}

func (s *Server) handleListSSHFiles(c *gin.Context) {
	q := s.parseSSHFileQuery(c)
	items, total, err := s.opts.Store.ListSSHFileLogs(q)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"items":     items,
		"total":     total,
		"page":      q.Page,
		"page_size": q.PageSize,
	})
}

func (s *Server) handleExportSSHFiles(c *gin.Context) {
	q := s.parseSSHFileQuery(c)
	q.Page = 1
	q.PageSize = 5000
	items, _, err := s.opts.Store.ListSSHFileLogs(q)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	u := currentUser(c)
	s.opts.Store.RecordOpLog(u.ID, u.Username, u.Role, "SSH_FILE_EXPORT", "ssh_files",
		fmt.Sprintf("导出 SFTP 文件审计记录 count=%d", len(items)), c.ClientIP(), "success")

	ts := time.Now().Format("20060102_150405")
	var buf bytes.Buffer
	buf.WriteString("\xEF\xBB\xBF")
	w := csv.NewWriter(&buf)
	_ = w.Write([]string{"ID", "时间", "平台用户", "资产", "主机", "SSH账号", "动作", "源路径", "目标路径", "文件大小", "SHA256", "状态", "错误信息"})
	for _, it := range items {
		_ = w.Write([]string{
			strconv.FormatUint(uint64(it.ID), 10),
			it.OccurredAt.Format("2006-01-02 15:04:05"),
			it.WebUsername,
			it.AssetName,
			it.Host,
			it.RemoteUser,
			it.Action,
			it.Path,
			it.TargetPath,
			strconv.FormatInt(it.FileSize, 10),
			it.SHA256,
			it.Status,
			it.ErrorMsg,
		})
	}
	w.Flush()
	c.Header("Content-Disposition", fmt.Sprintf(`attachment; filename="ssh_files_%s.csv"`, ts))
	c.Data(http.StatusOK, "text/csv; charset=utf-8", buf.Bytes())
}

// ==================== 告警通知渠道 (Slack / Teams / PagerDuty / Discord / Email / 飞书 / 钉钉 / 企业微信 / Webhook) ====================

func normalizeNotifyType(t string) string {
	switch strings.ToLower(strings.TrimSpace(t)) {
	case "slack":
		return "slack"
	case "teams", "msteams", "ms_teams":
		return "teams"
	case "pagerduty", "pd":
		return "pagerduty"
	case "discord":
		return "discord"
	case "email", "smtp":
		return "email"
	case "feishu", "lark":
		return "feishu"
	case "dingtalk", "ding":
		return "dingtalk"
	case "wecom", "wechat", "wxwork":
		return "wecom"
	default:
		return "webhook"
	}
}

func validateNotifyEndpoint(chType, rawURL string) (string, error) {
	u := strings.TrimSpace(rawURL)
	if chType == "pagerduty" && u == "" {
		return notify.DefaultPagerDutyEndpoint, nil
	}
	if chType == "email" {
		if !strings.HasPrefix(u, "smtp://") && !strings.HasPrefix(u, "smtps://") {
			return "", errors.New("Email 渠道地址必须为 smtp:// 或 smtps:// 格式（如 smtp://host:587?from=a@b.com&to=c@b.com&user=apikey）")
		}
		return u, nil
	}
	if !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") {
		return "", errors.New("webhook_url 必须以 http:// 或 https:// 开头")
	}
	return u, nil
}

func (s *Server) handleListNotifyChannels(c *gin.Context) {
	items, err := s.opts.Store.ListNotifyChannels()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": items})
}

func (s *Server) handleCreateNotifyChannel(c *gin.Context) {
	var req struct {
		Name        string `json:"name"`
		Type        string `json:"type"`
		WebhookURL  string `json:"webhook_url"`
		Secret      string `json:"secret"`
		Enabled     *bool  `json:"enabled"`
		MinSeverity string `json:"min_severity"`
		EventTypes  string `json:"event_types"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "参数错误"})
		return
	}
	chType := normalizeNotifyType(req.Type)
	normURL, uErr := validateNotifyEndpoint(chType, req.WebhookURL)
	if uErr != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": uErr.Error()})
		return
	}
	if chType == "pagerduty" && strings.TrimSpace(req.Secret) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "PagerDuty 渠道必须在 secret 字段提供 Integration / Routing Key"})
		return
	}
	req.WebhookURL = normURL
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = chType + "-告警机器人"
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	u := currentUser(c)
	ch := &store.NotifyChannel{
		Name:        name,
		Type:        chType,
		WebhookURL:  req.WebhookURL,
		Secret:      strings.TrimSpace(req.Secret),
		Enabled:     enabled,
		MinSeverity: strings.ToUpper(strings.TrimSpace(req.MinSeverity)),
		EventTypes:  strings.ToUpper(strings.TrimSpace(req.EventTypes)),
		CreatedBy:   u.Username,
	}
	if err := s.opts.Store.CreateNotifyChannel(ch); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	s.opts.Store.RecordOpLog(u.ID, u.Username, u.Role, "NOTIFY_CREATE", fmt.Sprintf("notify:%d", ch.ID),
		fmt.Sprintf("新增告警通知渠道 %s (%s)", ch.Name, ch.Type), c.ClientIP(), "success")
	c.JSON(http.StatusCreated, gin.H{"channel": ch})
}

func (s *Server) handleUpdateNotifyChannel(c *gin.Context) {
	id, err := parseUintParam(c, "id")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid channel id"})
		return
	}
	var req struct {
		Name        string `json:"name"`
		Type        string `json:"type"`
		WebhookURL  string `json:"webhook_url"`
		Secret      string `json:"secret"`
		ClearSecret bool   `json:"clear_secret"`
		Enabled     *bool  `json:"enabled"`
		MinSeverity string `json:"min_severity"`
		EventTypes  string `json:"event_types"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "参数错误"})
		return
	}
	updates := map[string]any{}
	if v := strings.TrimSpace(req.Name); v != "" {
		updates["name"] = v
	}
	if req.Type != "" {
		updates["type"] = normalizeNotifyType(req.Type)
	}
	if v := strings.TrimSpace(req.WebhookURL); v != "" {
		effType := ""
		if req.Type != "" {
			effType = normalizeNotifyType(req.Type)
		} else if existing, gErr := s.opts.Store.GetNotifyChannelByID(id); gErr == nil {
			effType = existing.Type
		}
		normURL, uErr := validateNotifyEndpoint(effType, v)
		if uErr != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": uErr.Error()})
			return
		}
		updates["webhook_url"] = normURL
	}
	if req.ClearSecret {
		updates["secret"] = ""
	} else if req.Secret != "" {
		updates["secret"] = strings.TrimSpace(req.Secret)
	}
	if req.Enabled != nil {
		updates["enabled"] = *req.Enabled
	}
	if v := strings.TrimSpace(req.MinSeverity); v != "" {
		updates["min_severity"] = strings.ToUpper(v)
	}
	if v := strings.TrimSpace(req.EventTypes); v != "" {
		updates["event_types"] = strings.ToUpper(v)
	}

	updated, err := s.opts.Store.UpdateNotifyChannel(id, updates)
	if errors.Is(err, store.ErrNotFound) {
		c.JSON(http.StatusNotFound, gin.H{"error": "告警渠道不存在"})
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	u := currentUser(c)
	s.opts.Store.RecordOpLog(u.ID, u.Username, u.Role, "NOTIFY_UPDATE", fmt.Sprintf("notify:%d", updated.ID),
		fmt.Sprintf("更新告警通知渠道 %s (enabled=%v)", updated.Name, updated.Enabled), c.ClientIP(), "success")
	c.JSON(http.StatusOK, gin.H{"channel": updated})
}

func (s *Server) handleDeleteNotifyChannel(c *gin.Context) {
	id, err := parseUintParam(c, "id")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid channel id"})
		return
	}
	if err := s.opts.Store.DeleteNotifyChannel(id); errors.Is(err, store.ErrNotFound) {
		c.JSON(http.StatusNotFound, gin.H{"error": "告警渠道不存在"})
		return
	} else if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	u := currentUser(c)
	s.opts.Store.RecordOpLog(u.ID, u.Username, u.Role, "NOTIFY_DELETE", fmt.Sprintf("notify:%d", id),
		"删除告警通知渠道", c.ClientIP(), "success")
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) handleTestNotifyChannel(c *gin.Context) {
	id, err := parseUintParam(c, "id")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid channel id"})
		return
	}
	ch, err := s.opts.Store.GetNotifyChannelByID(id)
	if errors.Is(err, store.ErrNotFound) {
		c.JSON(http.StatusNotFound, gin.H{"error": "告警渠道不存在"})
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	u := currentUser(c)
	ctx, cancel := context.WithTimeout(c.Request.Context(), 8*time.Second)
	defer cancel()
	testMsg := notify.AlertMessage{
		EventType:  "ALERT",
		Severity:   "HIGH",
		Source:     "system:test",
		RuleID:     "TEST-NOTIFY-001",
		Hostname:   s.opts.Store.Hostname(),
		HostIP:     "127.0.0.1",
		Username:   u.Username,
		Binary:     "op-audit",
		Target:     "告警通道连通性测试",
		Detail:     fmt.Sprintf("来自管理后台 %s 的测试消息，收到此消息说明「%s」渠道配置正常。", u.Username, ch.Name),
		OccurredAt: time.Now(),
	}
	sendErr := s.notifier.SendToChannel(ctx, *ch, testMsg)
	if sendErr != nil {
		s.opts.Store.RecordNotifySendResult(ch.ID, "failed", sendErr.Error())
		c.JSON(http.StatusOK, gin.H{"ok": false, "error": sendErr.Error()})
		return
	}
	s.opts.Store.RecordNotifySendResult(ch.ID, "success", "")
	c.JSON(http.StatusOK, gin.H{"ok": true})
}
