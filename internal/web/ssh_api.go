package web

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"op-audit/internal/sshbastion"
	"op-audit/internal/store"

	"github.com/gin-gonic/gin"
)

func (s *Server) registerSSHRoutes(api, authed, admin *gin.RouterGroup) {
	// WebSocket 端点通过一次性短期票据 ?ticket=... 认证，避免长效 JWT 出现在 URL 中
	api.GET("/ssh/ws", s.handleSSHWS)

	// 登录用户（admin + viewer 按权限分级访问）
	authed.GET("/ssh/stats", s.handleSSHStats)
	authed.GET("/ssh/assets", s.handleListSSHAssets)
	authed.POST("/ssh/tickets", s.handleCreateSSHTicket)

	authed.GET("/ssh/sessions/active", s.handleListActiveSSHSessions)
	authed.GET("/ssh/sessions", s.handleListSSHSessions)
	authed.GET("/ssh/sessions/:id", s.handleGetSSHSession)
	authed.GET("/ssh/sessions/:id/cast", s.handleGetSSHSessionCast)
	authed.GET("/ssh/sessions/:id/transcript", s.handleGetSSHSessionTranscript)

	authed.GET("/ssh/commands", s.handleListSSHCommands)
	authed.GET("/ssh/commands/export", s.handleExportSSHCommands)

	// 仅管理员可管理 SSH 资产清单、导入 Agent、连通性测试、强制踢下线与删除审计记录
	admin.POST("/ssh/assets", s.handleCreateSSHAsset)
	admin.PUT("/ssh/assets/:id", s.handleUpdateSSHAsset)
	admin.DELETE("/ssh/assets/:id", s.handleDeleteSSHAsset)
	admin.POST("/ssh/assets/:id/test", s.handleTestSSHAsset)
	admin.POST("/ssh/assets/import-agents", s.handleImportAgentsToSSH)

	admin.POST("/ssh/sessions/:uid/terminate", s.handleTerminateSSHSession)
	admin.DELETE("/ssh/sessions/:id", s.handleDeleteSSHSession)

	s.registerSSHExtraRoutes(authed, admin)
}

func (s *Server) handleSSHStats(c *gin.Context) {
	st, err := s.opts.Store.GetSSHStats()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if s.sshMgr != nil {
		st.ActiveSessions = int64(len(s.sshMgr.ListActiveSessions()))
	}
	c.JSON(http.StatusOK, gin.H{"stats": st})
}

func (s *Server) handleListSSHAssets(c *gin.Context) {
	u := currentUser(c)
	items, groups, err := s.opts.Store.ListAccessibleSSHAssets(u.ID, u.Role, store.SSHAssetQuery{
		Q:         c.Query("q"),
		GroupName: c.Query("group"),
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if s.tunnelHub != nil {
		for i := range items {
			if items[i].AgentID != "" {
				items[i].TunnelOnline = s.tunnelHub.IsOnline(items[i].AgentID)
			}
		}
	}
	c.JSON(http.StatusOK, gin.H{
		"items":  items,
		"groups": groups,
	})
}

type sshAssetReq struct {
	Name           string `json:"name"`
	Host           string `json:"host"`
	Port           int    `json:"port"`
	GroupName      string `json:"group_name"`
	AgentID        string `json:"agent_id"`
	Username       string `json:"username"`
	AuthType       string `json:"auth_type"` // password | private_key | manual
	Secret         string `json:"secret"`
	Passphrase     string `json:"passphrase"`
	UseAgentTunnel *bool  `json:"use_agent_tunnel"`
	AllowViewer    *bool  `json:"allow_viewer"`
	BlockDangerous *bool  `json:"block_dangerous"`
	Description    string `json:"description"`
	Tags           string `json:"tags"`
}

func normalizeSSHAuthType(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case store.SSHAuthPassword:
		return store.SSHAuthPassword
	case store.SSHAuthPrivateKey, "key":
		return store.SSHAuthPrivateKey
	default:
		return store.SSHAuthManual
	}
}

func (s *Server) handleCreateSSHAsset(c *gin.Context) {
	var req sshAssetReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请求参数错误"})
		return
	}
	req.Host = strings.TrimSpace(req.Host)
	req.Name = strings.TrimSpace(req.Name)
	if req.Host == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "服务器地址 (host) 不能为空"})
		return
	}
	if req.Name == "" {
		req.Name = req.Host
	}
	if req.Port <= 0 || req.Port > 65535 {
		req.Port = 22
	}
	authType := normalizeSSHAuthType(req.AuthType)

	var encSecret, encPass string
	if authType != store.SSHAuthManual && req.Secret != "" {
		var err error
		encSecret, err = s.sshMgr.Encrypt(req.Secret)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "加密凭证失败: " + err.Error()})
			return
		}
		if authType == store.SSHAuthPrivateKey && req.Passphrase != "" {
			encPass, err = s.sshMgr.Encrypt(req.Passphrase)
			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"error": "加密私钥口令失败: " + err.Error()})
				return
			}
		}
	}

	useTunnel := false
	if req.UseAgentTunnel != nil {
		useTunnel = *req.UseAgentTunnel
	} else if strings.TrimSpace(req.AgentID) != "" {
		useTunnel = true
	}
	allowViewer := false
	if req.AllowViewer != nil {
		allowViewer = *req.AllowViewer
	}
	blockDanger := true
	if req.BlockDangerous != nil {
		blockDanger = *req.BlockDangerous
	}

	u := currentUser(c)
	asset := &store.SSHAsset{
		Name:                req.Name,
		Host:                req.Host,
		Port:                req.Port,
		GroupName:           strings.TrimSpace(req.GroupName),
		AgentID:             strings.TrimSpace(req.AgentID),
		Username:            strings.TrimSpace(req.Username),
		AuthType:            authType,
		EncryptedSecret:     encSecret,
		EncryptedPassphrase: encPass,
		UseAgentTunnel:      useTunnel,
		AllowViewer:         allowViewer,
		BlockDangerous:      blockDanger,
		Description:         strings.TrimSpace(req.Description),
		Tags:                strings.TrimSpace(req.Tags),
		CreatedBy:           u.Username,
	}
	if err := s.opts.Store.CreateSSHAsset(asset); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	s.opts.Store.RecordOpLog(u.ID, u.Username, u.Role, "SSH_ASSET_CREATE", fmt.Sprintf("ssh_asset:%d", asset.ID),
		fmt.Sprintf("新增 SSH 资产 %s (%s@%s:%d, auth=%s, allow_viewer=%v)", asset.Name, asset.Username, asset.Host, asset.Port, asset.AuthType, asset.AllowViewer),
		c.ClientIP(), "success")
	c.JSON(http.StatusCreated, gin.H{"asset": asset})
}

func (s *Server) handleUpdateSSHAsset(c *gin.Context) {
	id, err := parseUintParam(c, "id")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid asset id"})
		return
	}
	var req sshAssetReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请求参数错误"})
		return
	}
	updates := map[string]any{}
	if v := strings.TrimSpace(req.Name); v != "" {
		updates["name"] = v
	}
	if v := strings.TrimSpace(req.Host); v != "" {
		updates["host"] = v
	}
	if req.Port > 0 && req.Port <= 65535 {
		updates["port"] = req.Port
	}
	if v := strings.TrimSpace(req.GroupName); v != "" {
		updates["group_name"] = v
	}
	updates["agent_id"] = strings.TrimSpace(req.AgentID)
	if v := strings.TrimSpace(req.Username); v != "" {
		updates["username"] = v
	}
	if req.AuthType != "" {
		authType := normalizeSSHAuthType(req.AuthType)
		updates["auth_type"] = authType
		if authType == store.SSHAuthManual {
			updates["encrypted_secret"] = ""
			updates["encrypted_passphrase"] = ""
		}
	}
	if req.Secret != "" {
		enc, encErr := s.sshMgr.Encrypt(req.Secret)
		if encErr != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "加密凭证失败: " + encErr.Error()})
			return
		}
		updates["encrypted_secret"] = enc
	}
	if req.Passphrase != "" {
		encP, encErr := s.sshMgr.Encrypt(req.Passphrase)
		if encErr != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "加密口令失败: " + encErr.Error()})
			return
		}
		updates["encrypted_passphrase"] = encP
	}
	if req.UseAgentTunnel != nil {
		updates["use_agent_tunnel"] = *req.UseAgentTunnel
	}
	if req.AllowViewer != nil {
		updates["allow_viewer"] = *req.AllowViewer
	}
	if req.BlockDangerous != nil {
		updates["block_dangerous"] = *req.BlockDangerous
	}
	updates["description"] = strings.TrimSpace(req.Description)
	updates["tags"] = strings.TrimSpace(req.Tags)

	updated, err := s.opts.Store.UpdateSSHAsset(id, updates)
	if errors.Is(err, store.ErrNotFound) {
		c.JSON(http.StatusNotFound, gin.H{"error": "SSH 资产不存在"})
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	u := currentUser(c)
	s.opts.Store.RecordOpLog(u.ID, u.Username, u.Role, "SSH_ASSET_UPDATE", fmt.Sprintf("ssh_asset:%d", updated.ID),
		fmt.Sprintf("更新 SSH 资产 %s (%s@%s:%d)", updated.Name, updated.Username, updated.Host, updated.Port),
		c.ClientIP(), "success")
	c.JSON(http.StatusOK, gin.H{"asset": updated})
}

func (s *Server) handleDeleteSSHAsset(c *gin.Context) {
	id, err := parseUintParam(c, "id")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid asset id"})
		return
	}
	asset, err := s.opts.Store.GetSSHAssetByID(id)
	if errors.Is(err, store.ErrNotFound) {
		c.JSON(http.StatusNotFound, gin.H{"error": "SSH 资产不存在"})
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if err := s.opts.Store.DeleteSSHAsset(id); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	u := currentUser(c)
	s.opts.Store.RecordOpLog(u.ID, u.Username, u.Role, "SSH_ASSET_DELETE", fmt.Sprintf("ssh_asset:%d", id),
		fmt.Sprintf("删除 SSH 资产 %s (%s:%d)", asset.Name, asset.Host, asset.Port), c.ClientIP(), "success")
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) handleImportAgentsToSSH(c *gin.Context) {
	u := currentUser(c)
	added, skipped, err := s.opts.Store.ImportAgentsAsSSHAssets(u.Username)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	s.opts.Store.RecordOpLog(u.ID, u.Username, u.Role, "SSH_ASSET_IMPORT", "agents",
		fmt.Sprintf("从已接入 Agent 导入 SSH 资产：新增 %d，跳过 %d", added, skipped), c.ClientIP(), "success")
	c.JSON(http.StatusOK, gin.H{"added": added, "skipped": skipped})
}

func (s *Server) handleTestSSHAsset(c *gin.Context) {
	id, err := parseUintParam(c, "id")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid asset id"})
		return
	}
	asset, err := s.opts.Store.GetSSHAssetByID(id)
	if errors.Is(err, store.ErrNotFound) {
		c.JSON(http.StatusNotFound, gin.H{"error": "SSH 资产不存在"})
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	var req struct {
		Username   string `json:"username"`
		AuthType   string `json:"auth_type"`
		Secret     string `json:"secret"`
		Passphrase string `json:"passphrase"`
	}
	_ = c.ShouldBindJSON(&req)

	remoteUser := asset.Username
	if strings.TrimSpace(req.Username) != "" {
		remoteUser = strings.TrimSpace(req.Username)
	}
	authType := asset.AuthType
	secret := req.Secret
	passphrase := req.Passphrase
	if authType != store.SSHAuthManual && secret == "" {
		secret, err = s.sshMgr.Decrypt(asset.EncryptedSecret)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "解密托管凭证失败"})
			return
		}
		if asset.EncryptedPassphrase != "" && passphrase == "" {
			passphrase, _ = s.sshMgr.Decrypt(asset.EncryptedPassphrase)
		}
	} else if authType == store.SSHAuthManual {
		if req.AuthType != "" {
			authType = normalizeSSHAuthType(req.AuthType)
		} else {
			authType = store.SSHAuthPassword
		}
	}

	ctx, cancel := context.WithTimeout(c.Request.Context(), 15*time.Second)
	defer cancel()
	res := s.sshMgr.TestConnection(ctx, asset.Host, asset.Port, asset.AgentID, asset.UseAgentTunnel, remoteUser, authType, secret, passphrase)
	if res.OK && res.Fingerprint != "" {
		_ = s.opts.Store.TouchSSHAssetConnected(asset.ID, res.Fingerprint, time.Now())
	}
	c.JSON(http.StatusOK, res)
}

// ==================== WebSocket 票据签发与代理连接 ====================

func (s *Server) handleCreateSSHTicket(c *gin.Context) {
	if s.sshMgr == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "WebSSH 堡垒机模块未初始化"})
		return
	}
	u := currentUser(c)
	isAdmin := u != nil && u.Role == store.RoleAdmin

	var req struct {
		Mode            string `json:"mode"` // ssh (default) | watch
		AssetID         *uint  `json:"asset_id"`
		Host            string `json:"host"`
		Port            int    `json:"port"`
		AssetName       string `json:"asset_name"`
		Username        string `json:"username"`
		AuthType        string `json:"auth_type"` // password | private_key
		Secret          string `json:"secret"`
		Passphrase      string `json:"passphrase"`
		BlockDangerous  *bool  `json:"block_dangerous"`
		Cols            int    `json:"cols"`
		Rows            int    `json:"rows"`
		WatchSessionUID string `json:"watch_session_uid"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请求参数错误"})
		return
	}

	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode == "" {
		mode = "ssh"
	}

	// 模式 1：管理员实时只读旁观在线会话
	if mode == "watch" {
		if !isAdmin {
			c.JSON(http.StatusForbidden, gin.H{"error": "仅管理员可开启在线会话实时旁观"})
			return
		}
		uid := strings.TrimSpace(req.WatchSessionUID)
		if uid == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "watch_session_uid 不能为空"})
			return
		}
		tkID, err := s.sshMgr.IssueTicket(&sshbastion.ConnectTicket{
			Mode:            "watch",
			WebUserID:       u.ID,
			WebUsername:     u.Username,
			WebUserRole:     u.Role,
			ClientIP:        c.ClientIP(),
			WatchSessionUID: uid,
		})
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		s.opts.Store.RecordOpLog(u.ID, u.Username, u.Role, "SSH_WATCH", "ssh_session:"+uid, "开启只读实时旁观", c.ClientIP(), "success")
		c.JSON(http.StatusOK, gin.H{"ticket": tkID})
		return
	}

	// 模式 2：选择资产清单中的服务器进行 WebSSH 登录，或管理员快速直连
	tk := &sshbastion.ConnectTicket{
		Mode:           "ssh",
		WebUserID:      u.ID,
		WebUsername:    u.Username,
		WebUserRole:    u.Role,
		ClientIP:       c.ClientIP(),
		Cols:           req.Cols,
		Rows:           req.Rows,
		BlockDangerous: true,
	}

	if req.AssetID != nil && *req.AssetID > 0 {
		asset, err := s.opts.Store.GetSSHAssetByID(*req.AssetID)
		if errors.Is(err, store.ErrNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": "目标 SSH 资产不存在"})
			return
		}
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		perms := s.opts.Store.EvaluateAssetAccess(u.ID, u.Role, asset)
		if !perms.Allowed || !perms.AllowSSH {
			c.JSON(http.StatusForbidden, gin.H{"error": "当前账号未获授权登录该服务器资产（或临时授权已过期）"})
			return
		}

		aid := asset.ID
		tk.AssetID = &aid
		tk.AssetName = asset.Name
		tk.Host = asset.Host
		tk.Port = asset.Port
		tk.AgentID = asset.AgentID
		tk.UseAgentTunnel = asset.UseAgentTunnel
		tk.RemoteUser = asset.Username
		if strings.TrimSpace(req.Username) != "" {
			tk.RemoteUser = strings.TrimSpace(req.Username)
		}
		tk.BlockDangerous = asset.BlockDangerous || perms.ForceBlockDanger
		tk.AllowSFTPUpload = perms.AllowSFTPUpload
		tk.AllowSFTPDownload = perms.AllowSFTPDownload
		tk.AllowSFTPDelete = perms.AllowSFTPDelete

		if asset.AuthType == store.SSHAuthManual {
			tk.AuthType = normalizeSSHAuthType(req.AuthType)
			if tk.AuthType == store.SSHAuthManual {
				tk.AuthType = store.SSHAuthPassword
			}
			tk.Secret = req.Secret
			tk.Passphrase = req.Passphrase
			if tk.Secret == "" {
				c.JSON(http.StatusBadRequest, gin.H{"error": "该资产需手动输入 SSH 密码或私钥"})
				return
			}
		} else {
			tk.AuthType = asset.AuthType
			if req.Secret != "" {
				// 允许登录时临时覆盖凭证
				tk.Secret = req.Secret
				tk.Passphrase = req.Passphrase
			} else {
				dec, decErr := s.sshMgr.Decrypt(asset.EncryptedSecret)
				if decErr != nil || dec == "" {
					c.JSON(http.StatusBadRequest, gin.H{"error": "该资产尚未配置托管凭证，请联系管理员编辑资产或手动输入凭证"})
					return
				}
				tk.Secret = dec
				if asset.EncryptedPassphrase != "" {
					tk.Passphrase, _ = s.sshMgr.Decrypt(asset.EncryptedPassphrase)
				}
			}
		}
	} else {
		// 未指定资产 ID：仅管理员允许临时快速直连
		if !isAdmin {
			c.JSON(http.StatusForbidden, gin.H{"error": "普通用户只能从已授权的资产清单中选择服务器登录"})
			return
		}
		tk.AllowSFTPUpload = true
		tk.AllowSFTPDownload = true
		tk.AllowSFTPDelete = true
		host := strings.TrimSpace(req.Host)
		if host == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "请指定目标服务器地址或选择资产"})
			return
		}
		port := req.Port
		if port <= 0 || port > 65535 {
			port = 22
		}
		rUser := strings.TrimSpace(req.Username)
		if rUser == "" {
			rUser = "root"
		}
		aName := strings.TrimSpace(req.AssetName)
		if aName == "" {
			aName = fmt.Sprintf("直连 %s", host)
		}
		authType := normalizeSSHAuthType(req.AuthType)
		if authType == store.SSHAuthManual {
			authType = store.SSHAuthPassword
		}
		if req.Secret == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "请填写 SSH 登录密码或私钥"})
			return
		}
		tk.AssetName = aName
		tk.Host = host
		tk.Port = port
		tk.RemoteUser = rUser
		tk.AuthType = authType
		tk.Secret = req.Secret
		tk.Passphrase = req.Passphrase
		if req.BlockDangerous != nil {
			tk.BlockDangerous = *req.BlockDangerous
		}
	}

	tkID, err := s.sshMgr.IssueTicket(tk)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"ticket":     tkID,
		"asset_name": tk.AssetName,
		"host":       tk.Host,
		"port":       tk.Port,
		"username":   tk.RemoteUser,
	})
}

func (s *Server) handleSSHWS(c *gin.Context) {
	if s.sshMgr == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "WebSSH 堡垒机模块未初始化"})
		return
	}
	ticket := strings.TrimSpace(c.Query("ticket"))
	if ticket == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "missing ssh ticket"})
		return
	}
	s.sshMgr.ServeWS(c.Writer, c.Request, ticket)
}

// ==================== 在线会话监控与强制断开 ====================

func (s *Server) handleListActiveSSHSessions(c *gin.Context) {
	if s.sshMgr == nil {
		c.JSON(http.StatusOK, gin.H{"items": []any{}})
		return
	}
	u := currentUser(c)
	isAdmin := u != nil && u.Role == store.RoleAdmin
	all := s.sshMgr.ListActiveSessions()
	if isAdmin {
		c.JSON(http.StatusOK, gin.H{"items": all})
		return
	}
	own := make([]sshbastion.ActiveSessionInfo, 0)
	for _, it := range all {
		if it.WebUserID == u.ID {
			own = append(own, it)
		}
	}
	c.JSON(http.StatusOK, gin.H{"items": own})
}

func (s *Server) handleTerminateSSHSession(c *gin.Context) {
	if s.sshMgr == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "WebSSH 堡垒机未初始化"})
		return
	}
	uid := strings.TrimSpace(c.Param("uid"))
	var req struct {
		Reason string `json:"reason"`
	}
	_ = c.ShouldBindJSON(&req)
	u := currentUser(c)
	if err := s.sshMgr.KickSession(uid, u.Username, req.Reason); errors.Is(err, store.ErrNotFound) {
		c.JSON(http.StatusNotFound, gin.H{"error": "目标活跃会话不存在或已结束"})
		return
	}
	s.opts.Store.RecordOpLog(u.ID, u.Username, u.Role, "SSH_SESSION_KICK", "ssh_session:"+uid,
		fmt.Sprintf("强制断开 WebSSH 会话 %s (reason=%s)", uid, req.Reason), c.ClientIP(), "success")
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// ==================== SSH 审计会话、录像回放与命令审计 ====================

func (s *Server) handleListSSHSessions(c *gin.Context) {
	q := store.SSHSessionQuery{
		Q:           c.Query("q"),
		Host:        c.Query("host"),
		WebUsername: c.Query("web_username"),
		RemoteUser:  c.Query("remote_user"),
		Status:      c.Query("status"),
		HasDanger:   c.Query("has_danger") == "true" || c.Query("has_danger") == "1",
		From:        parseTimeQuery(c, "from"),
		To:          parseTimeQuery(c, "to"),
		Page:        parseIntQuery(c, "page", 1),
		PageSize:    parseIntQuery(c, "page_size", 20),
	}
	items, total, err := s.opts.Store.ListSSHSessions(q)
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

func (s *Server) handleGetSSHSession(c *gin.Context) {
	id, err := parseUintParam(c, "id")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid session id"})
		return
	}
	sess, err := s.opts.Store.GetSSHSessionByID(id)
	if errors.Is(err, store.ErrNotFound) {
		c.JSON(http.StatusNotFound, gin.H{"error": "SSH 审计会话不存在"})
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	cmds, err := s.opts.Store.ListSSHCommandsBySession(sess.ID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"session": sess, "commands": cmds})
}

func (s *Server) sshRecordingCandidates(sess *store.SSHSession) []string {
	if s.sshMgr != nil && sess.Status == store.SSHSessionActive {
		s.sshMgr.FlushSessionByUID(sess.SessionUID)
	}
	candidates := []string{sess.FilePath}
	if sess.FilePath != "" && !strings.HasSuffix(sess.FilePath, ".tmp") {
		candidates = append(candidates, sess.FilePath+".tmp")
	}
	return candidates
}

func (s *Server) resolveSSHRecordingFile(sess *store.SSHSession) (string, error) {
	for _, p := range s.sshRecordingCandidates(sess) {
		if p == "" {
			continue
		}
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p, nil
		}
	}
	return "", os.ErrNotExist
}

func (s *Server) handleGetSSHSessionCast(c *gin.Context) {
	id, err := parseUintParam(c, "id")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid session id"})
		return
	}
	sess, err := s.opts.Store.GetSSHSessionByID(id)
	if errors.Is(err, store.ErrNotFound) {
		c.JSON(http.StatusNotFound, gin.H{"error": "SSH 审计会话不存在"})
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	rc, src, size, err := s.storageMgr.OpenStream(c.Request.Context(), s.sshRecordingCandidates(sess), sess.StorageBackend, sess.StorageKey)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "SSH 录像文件不存在（可能是连接未建立成功）"})
		return
	}
	defer rc.Close()

	c.Header("X-Recording-Storage", src)
	if c.Query("download") == "1" || c.Query("download") == "true" {
		c.Header("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filepath.Base(sess.FileName)))
		c.Header("Content-Type", "application/gzip")
		if size > 0 {
			c.Header("Content-Length", strconv.FormatInt(size, 10))
		}
		c.Status(http.StatusOK)
		_, _ = io.Copy(c.Writer, rc)
		return
	}

	gz, err := gzip.NewReader(rc)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "录像文件 gzip 格式异常"})
		return
	}
	defer gz.Close()

	var buf bytes.Buffer
	_, readErr := io.Copy(&buf, gz)
	if readErr != nil && !errors.Is(readErr, io.ErrUnexpectedEOF) && !errors.Is(readErr, io.EOF) {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "解压录像失败: " + readErr.Error()})
		return
	}
	c.Data(http.StatusOK, "text/plain; charset=utf-8", buf.Bytes())
}

func (s *Server) handleGetSSHSessionTranscript(c *gin.Context) {
	id, err := parseUintParam(c, "id")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid session id"})
		return
	}
	sess, err := s.opts.Store.GetSSHSessionByID(id)
	if errors.Is(err, store.ErrNotFound) {
		c.JSON(http.StatusNotFound, gin.H{"error": "SSH 审计会话不存在"})
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	rc, _, _, err := s.storageMgr.OpenStream(c.Request.Context(), s.sshRecordingCandidates(sess), sess.StorageBackend, sess.StorageKey)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "SSH 录像文件不存在"})
		return
	}
	defer rc.Close()
	gz, err := gzip.NewReader(rc)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	defer gz.Close()

	var lines []TranscriptLine
	var curBuf strings.Builder
	var curTs float64
	hasCur := false

	sc := bufio.NewScanner(gz)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue
		}
		var row []json.RawMessage
		if err := json.Unmarshal(sc.Bytes(), &row); err != nil || len(row) < 3 {
			continue
		}
		var ts float64
		var evType, payload string
		_ = json.Unmarshal(row[0], &ts)
		_ = json.Unmarshal(row[1], &evType)
		_ = json.Unmarshal(row[2], &payload)
		if evType != "o" {
			continue
		}
		clean := ansiStripRe.ReplaceAllString(payload, "")
		parts := strings.Split(clean, "\n")
		for idx, part := range parts {
			if !hasCur && part != "" {
				curTs = ts
				hasCur = true
			}
			curBuf.WriteString(part)
			if idx < len(parts)-1 {
				txt := strings.TrimSpace(curBuf.String())
				if txt != "" {
					lines = append(lines, TranscriptLine{Time: curTs, Text: txt})
				}
				curBuf.Reset()
				hasCur = false
			}
		}
	}
	if txt := strings.TrimSpace(curBuf.String()); txt != "" {
		lines = append(lines, TranscriptLine{Time: curTs, Text: txt})
	}
	c.JSON(http.StatusOK, gin.H{"lines": lines})
}

func (s *Server) handleDeleteSSHSession(c *gin.Context) {
	id, err := parseUintParam(c, "id")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid session id"})
		return
	}
	sess, err := s.opts.Store.DeleteSSHSession(id)
	if errors.Is(err, store.ErrNotFound) {
		c.JSON(http.StatusNotFound, gin.H{"error": "SSH 审计会话不存在"})
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	_ = s.storageMgr.Delete(c.Request.Context(), s.sshRecordingCandidates(sess), sess.StorageBackend, sess.StorageKey)
	u := currentUser(c)
	s.opts.Store.RecordOpLog(u.ID, u.Username, u.Role, "SSH_SESSION_DELETE", "ssh_session:"+sess.SessionUID,
		fmt.Sprintf("删除 SSH 审计会话 id=%d (%s@%s)", sess.ID, sess.RemoteUser, sess.Host), c.ClientIP(), "success")
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) parseSSHCommandQuery(c *gin.Context) store.SSHCommandQuery {
	q := store.SSHCommandQuery{
		Q:           c.Query("q"),
		Host:        c.Query("host"),
		WebUsername: c.Query("web_username"),
		RiskLevel:   c.Query("risk_level"),
		Action:      c.Query("action"),
		From:        parseTimeQuery(c, "from"),
		To:          parseTimeQuery(c, "to"),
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

func (s *Server) handleListSSHCommands(c *gin.Context) {
	q := s.parseSSHCommandQuery(c)
	items, total, err := s.opts.Store.ListSSHCommands(q)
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

func (s *Server) handleExportSSHCommands(c *gin.Context) {
	q := s.parseSSHCommandQuery(c)
	q.Page = 1
	q.PageSize = 5000
	items, _, err := s.opts.Store.ListSSHCommands(q)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	u := currentUser(c)
	format := strings.ToLower(strings.TrimSpace(c.DefaultQuery("format", "csv")))
	s.opts.Store.RecordOpLog(u.ID, u.Username, u.Role, "SSH_CMD_EXPORT", "ssh_commands",
		fmt.Sprintf("导出 SSH 命令审计记录 format=%s count=%d", format, len(items)), c.ClientIP(), "success")

	ts := time.Now().Format("20060102_150405")
	if format == "json" {
		c.Header("Content-Disposition", fmt.Sprintf(`attachment; filename="ssh_commands_%s.json"`, ts))
		c.JSON(http.StatusOK, items)
		return
	}

	var buf bytes.Buffer
	buf.WriteString("\xEF\xBB\xBF")
	w := csv.NewWriter(&buf)
	_ = w.Write([]string{"ID", "执行时间", "平台用户", "资产名称", "主机", "SSH账号", "执行命令", "风险级别", "动作", "命中规则", "会话ID", "录像偏移(秒)"})
	for _, it := range items {
		_ = w.Write([]string{
			strconv.FormatUint(uint64(it.ID), 10),
			it.ExecutedAt.Format("2006-01-02 15:04:05"),
			it.WebUsername,
			it.AssetName,
			it.Host,
			it.RemoteUser,
			it.Command,
			it.RiskLevel,
			it.Action,
			it.MatchedRule,
			strconv.FormatUint(uint64(it.SessionID), 10),
			fmt.Sprintf("%.2f", it.RelSec),
		})
	}
	w.Flush()
	c.Header("Content-Disposition", fmt.Sprintf(`attachment; filename="ssh_commands_%s.csv"`, ts))
	c.Data(http.StatusOK, "text/csv; charset=utf-8", buf.Bytes())
}
