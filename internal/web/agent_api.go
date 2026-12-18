package web

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"op-audit/internal/storage"
	"op-audit/internal/store"

	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
)

const (
	ctxAgentKey      = "auth_agent"
	maxUploadBytes   = 100 << 20 // 单个录像文件上传上限 100MB
	maxEventBatchLen = 500
)

var safePathSegRe = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)

func sanitizePathSeg(s string) string {
	s = strings.TrimSpace(s)
	s = safePathSegRe.ReplaceAllString(s, "_")
	s = strings.Trim(s, "._")
	if s == "" {
		return "unknown"
	}
	if len(s) > 96 {
		s = s[:96]
	}
	return s
}

func (s *Server) registerAgentRoutes(api *gin.RouterGroup, authed, admin *gin.RouterGroup) {
	// ==================== 1. Agent 主动出向通讯协议 (/api/v1/agent/*) ====================
	agPub := api.Group("/agent")
	{
		agPub.POST("/register", s.handleAgentRegister)
	}

	agAuthed := api.Group("/agent")
	agAuthed.Use(s.agentAuthMiddleware())
	{
		agAuthed.POST("/heartbeat", s.handleAgentHeartbeat)
		agAuthed.POST("/events/batch", s.handleAgentEventsBatch)
		agAuthed.POST("/sessions/upsert", s.handleAgentSessionUpsert)
		agAuthed.PUT("/sessions/:uid/upload", s.handleAgentSessionUpload)
		agAuthed.GET("/rules", s.handleAgentGetRules)
		agAuthed.POST("/rules/ack", s.handleAgentRulesAck)
		agAuthed.GET("/tunnel", s.handleAgentTunnel)
	}

	// ==================== 2. Web 管理后台主机资产与策略版本接口 ====================
	authed.GET("/agents", s.handleListAgents)
	authed.GET("/policies/versions", s.handleListPolicyVersions)

	admin.GET("/agents/enroll", s.handleGetEnrollInfo)
	admin.POST("/agents/enroll/rotate", s.handleRotateEnrollToken)
	admin.PUT("/agents/:id", s.handleUpdateAgentAdmin)
	admin.DELETE("/agents/:id", s.handleDeleteAgent)
}

func (s *Server) agentAuthMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		agentID := strings.TrimSpace(c.GetHeader("X-Agent-ID"))
		authHeader := c.GetHeader("Authorization")
		rawToken := ""
		if strings.HasPrefix(authHeader, "Bearer ") {
			rawToken = strings.TrimSpace(strings.TrimPrefix(authHeader, "Bearer "))
		}
		if agentID == "" || rawToken == "" {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "missing agent credentials"})
			return
		}
		ag, err := s.opts.Store.AuthenticateAgent(agentID, rawToken)
		if errors.Is(err, store.ErrAgentDisabled) {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "agent is disabled by administrator"})
			return
		}
		if err != nil {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "invalid agent credentials"})
			return
		}
		c.Set(ctxAgentKey, ag)
		c.Next()
	}
}

func currentAgent(c *gin.Context) *store.Agent {
	v, ok := c.Get(ctxAgentKey)
	if !ok {
		return nil
	}
	ag, _ := v.(*store.Agent)
	return ag
}

func (s *Server) handleAgentRegister(c *gin.Context) {
	enrollTok := strings.TrimSpace(c.GetHeader("X-Enroll-Token"))
	if enrollTok == "" {
		if h := c.GetHeader("Authorization"); strings.HasPrefix(h, "Bearer ") {
			enrollTok = strings.TrimSpace(strings.TrimPrefix(h, "Bearer "))
		}
	}
	if !s.opts.Store.VerifyEnrollToken(enrollTok) {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid enrollment token"})
		return
	}

	var req struct {
		AgentID          string   `json:"agent_id" binding:"required"`
		Hostname         string   `json:"hostname"`
		IP               string   `json:"ip"`
		GroupName        string   `json:"group_name"`
		OSInfo           string   `json:"os_info"`
		KernelVersion    string   `json:"kernel_version"`
		Arch             string   `json:"arch"`
		AgentVersion     string   `json:"agent_version"`
		LSMMode          string   `json:"lsm_mode"`
		LSMExecActive    bool     `json:"lsm_exec_active"`
		LSMVFSActive     bool     `json:"lsm_vfs_active"`
		LSMScope         string   `json:"lsm_scope"`
		AttachedHooks    []string `json:"attached_hooks"`
		RecordingEnabled bool     `json:"recording_enabled"`
		RulesVersion     int64    `json:"rules_version"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid registration payload: " + err.Error()})
		return
	}

	ip := strings.TrimSpace(req.IP)
	if ip == "" {
		ip = c.ClientIP()
	}
	ag, agentToken, err := s.opts.Store.RegisterOrUpdateAgent(store.AgentRegisterInput{
		AgentID:          req.AgentID,
		Hostname:         req.Hostname,
		IP:               ip,
		GroupName:        req.GroupName,
		OSInfo:           req.OSInfo,
		KernelVersion:    req.KernelVersion,
		Arch:             req.Arch,
		AgentVersion:     req.AgentVersion,
		LSMMode:          req.LSMMode,
		LSMExecActive:    req.LSMExecActive,
		LSMVFSActive:     req.LSMVFSActive,
		LSMScope:         req.LSMScope,
		AttachedHooks:    strings.Join(req.AttachedHooks, ","),
		RecordingEnabled: req.RecordingEnabled,
		RulesVersion:     req.RulesVersion,
	})
	if errors.Is(err, store.ErrAgentDisabled) {
		c.JSON(http.StatusForbidden, gin.H{"error": "agent has been disabled by administrator"})
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	s.opts.Store.RecordOpLog(0, "agent:"+ag.Hostname, "agent", "AGENT_REGISTER", "agent:"+ag.AgentID,
		fmt.Sprintf("节点接入 hostname=%s ip=%s kernel=%s lsm_exec=%v", ag.Hostname, ag.IP, ag.KernelVersion, ag.LSMExecActive),
		c.ClientIP(), "success")

	c.JSON(http.StatusOK, gin.H{
		"agent_id":               ag.AgentID,
		"agent_token":            agentToken,
		"desired_rules_version":  s.opts.Store.LatestPolicyVersionNumber(),
		"heartbeat_interval_sec": 15,
	})
}

func (s *Server) handleAgentHeartbeat(c *gin.Context) {
	ag := currentAgent(c)
	var req struct {
		IP               string   `json:"ip"`
		LSMExecActive    bool     `json:"lsm_exec_active"`
		LSMVFSActive     bool     `json:"lsm_vfs_active"`
		LSMScope         string   `json:"lsm_scope"`
		AttachedHooks    []string `json:"attached_hooks"`
		RecordingEnabled bool     `json:"recording_enabled"`
		RulesVersion     int64    `json:"rules_version"`
		ActiveSessions   int      `json:"active_sessions"`
		PendingSpool     int      `json:"pending_spool"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	if err := s.opts.Store.RecordAgentHeartbeat(ag.AgentID, store.AgentHeartbeatInput{
		IP:               req.IP,
		LSMExecActive:    req.LSMExecActive,
		LSMVFSActive:     req.LSMVFSActive,
		LSMScope:         req.LSMScope,
		AttachedHooks:    strings.Join(req.AttachedHooks, ","),
		RecordingEnabled: req.RecordingEnabled,
		RulesVersion:     req.RulesVersion,
		ActiveSessions:   req.ActiveSessions,
		PendingSpool:     req.PendingSpool,
	}); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"ok":                    true,
		"desired_rules_version": s.opts.Store.LatestPolicyVersionNumber(),
		"server_time":           time.Now().UTC().Format(time.RFC3339),
	})
}

func (s *Server) handleAgentEventsBatch(c *gin.Context) {
	ag := currentAgent(c)
	var req struct {
		Events []store.AuditEvent `json:"events" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid events payload: " + err.Error()})
		return
	}
	if len(req.Events) > maxEventBatchLen {
		c.JSON(http.StatusBadRequest, gin.H{"error": fmt.Sprintf("batch too large (max %d)", maxEventBatchLen)})
		return
	}

	// 强制绑定已认证节点身份，防止 Agent 伪造其他主机事件
	for i := range req.Events {
		req.Events[i].ID = 0
		req.Events[i].AgentID = ag.AgentID
		if req.Events[i].Hostname == "" {
			req.Events[i].Hostname = ag.Hostname
		}
		if req.Events[i].HostIP == "" {
			req.Events[i].HostIP = ag.IP
		}
	}

	accepted, duplicates, err := s.opts.Store.IngestAuditEventsBatch(req.Events)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if accepted > 0 && s.notifier != nil {
		for i := range req.Events {
			if req.Events[i].EventType == "BLOCKED" || req.Events[i].EventType == "ALERT" {
				s.notifier.DispatchAuditEvent(&req.Events[i])
			}
		}
	}
	c.JSON(http.StatusOK, gin.H{
		"ok":         true,
		"accepted":   accepted,
		"duplicates": duplicates,
	})
}

var agentTunnelUpgrader = websocket.Upgrader{
	ReadBufferSize:  16384,
	WriteBufferSize: 16384,
	CheckOrigin:     func(r *http.Request) bool { return true },
}

// handleAgentTunnel 接管 Agent 主动发起的 WebSocket 反向 SSH 隧道（实现无公网端口内网穿透）
func (s *Server) handleAgentTunnel(c *gin.Context) {
	if s.tunnelHub == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "tunnel hub unavailable"})
		return
	}
	ag := currentAgent(c)
	ws, err := agentTunnelUpgrader.Upgrade(c.Writer, c.Request, nil)
	if err != nil {
		return
	}
	s.tunnelHub.ServeAgentWS(ag.AgentID, ws)
}

func (s *Server) handleAgentSessionUpsert(c *gin.Context) {
	ag := currentAgent(c)
	var req struct {
		SessionUID     string     `json:"session_uid" binding:"required"`
		SessionKey     string     `json:"session_key" binding:"required"`
		MntNsInum      uint32     `json:"mnt_ns_inum"`
		TTYName        string     `json:"tty_name"`
		LoginUID       uint32     `json:"login_uid"`
		Username       string     `json:"username"`
		FileName       string     `json:"file_name" binding:"required"`
		FileSize       int64      `json:"file_size"`
		Status         string     `json:"status"`
		StartedAt      time.Time  `json:"started_at"`
		EndedAt        *time.Time `json:"ended_at"`
		DurationSec    float64    `json:"duration_sec"`
		OutputBytes    int64      `json:"output_bytes"`
		BlockedCount   int        `json:"blocked_count"`
		AlertCount     int        `json:"alert_count"`
		TruncatedCount int        `json:"truncated_count"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid session payload: " + err.Error()})
		return
	}

	// 严格隔离：session_uid 必须归属当前已认证的 agent_id
	prefix := ag.AgentID + ":"
	if !strings.HasPrefix(req.SessionUID, prefix) {
		c.JSON(http.StatusForbidden, gin.H{"error": "session_uid does not match authenticated agent_id"})
		return
	}

	sess, err := s.opts.Store.UpsertRemoteSession(&store.TTYSession{
		SessionUID:     req.SessionUID,
		AgentID:        ag.AgentID,
		Hostname:       ag.Hostname,
		HostIP:         ag.IP,
		SessionKey:     req.SessionKey,
		MntNsInum:      req.MntNsInum,
		TTYName:        req.TTYName,
		LoginUID:       req.LoginUID,
		Username:       req.Username,
		FileName:       filepath.Base(req.FileName),
		FilePath:       "",
		FileSize:       req.FileSize,
		Uploaded:       false,
		Status:         req.Status,
		StartedAt:      req.StartedAt,
		EndedAt:        req.EndedAt,
		DurationSec:    req.DurationSec,
		OutputBytes:    req.OutputBytes,
		BlockedCount:   req.BlockedCount,
		AlertCount:     req.AlertCount,
		TruncatedCount: req.TruncatedCount,
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"ok":          true,
		"session_id":  sess.ID,
		"session_uid": sess.SessionUID,
	})
}

func (s *Server) handleAgentSessionUpload(c *gin.Context) {
	ag := currentAgent(c)
	uid := c.Param("uid")
	if !strings.HasPrefix(uid, ag.AgentID+":") {
		c.JSON(http.StatusForbidden, gin.H{"error": "session_uid does not belong to authenticated agent"})
		return
	}

	sess, err := s.opts.Store.GetSessionByUID(uid)
	if errors.Is(err, store.ErrNotFound) {
		c.JSON(http.StatusNotFound, gin.H{"error": "session metadata not registered; upsert session first"})
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	// 按 records/<agent_id>/<YYYY-MM>/<file_name> 分目录落盘，避免跨主机冲突与单目录文件过多
	safeAgent := sanitizePathSeg(ag.AgentID)
	monthDir := sess.StartedAt.Format("2006-01")
	if monthDir == "" || strings.HasPrefix(monthDir, "0001") {
		monthDir = time.Now().Format("2006-01")
	}
	safeFile := filepath.Base(sess.FileName)
	if !strings.HasSuffix(safeFile, ".cast.gz") {
		safeFile += ".cast.gz"
	}

	destDir := filepath.Join(s.opts.RecordsDir, safeAgent, monthDir)
	if err := os.MkdirAll(destDir, 0750); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "mkdir recording dir failed: " + err.Error()})
		return
	}
	destPath := filepath.Join(destDir, safeFile)
	tmpPath := destPath + ".uploading"

	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxUploadBytes)
	out, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0640)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "create upload tmp failed: " + err.Error()})
		return
	}

	hasher := sha256.New()
	written, copyErr := io.Copy(io.MultiWriter(out, hasher), c.Request.Body)
	closeErr := out.Close()
	if copyErr != nil || closeErr != nil {
		_ = os.Remove(tmpPath)
		c.JSON(http.StatusBadRequest, gin.H{"error": "upload stream failed"})
		return
	}

	gotSHA := hex.EncodeToString(hasher.Sum(nil))
	if wantSHA := strings.ToLower(strings.TrimSpace(c.GetHeader("X-Content-SHA256"))); wantSHA != "" && wantSHA != gotSHA {
		_ = os.Remove(tmpPath)
		c.JSON(http.StatusBadRequest, gin.H{"error": "sha256 mismatch"})
		return
	}

	if err := os.Rename(tmpPath, destPath); err != nil {
		_ = os.Remove(tmpPath)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "commit upload failed: " + err.Error()})
		return
	}

	updated, err := s.opts.Store.MarkRemoteSessionUploaded(uid, destPath, written)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	// 异步提取录像纯文本写入全文倒排索引，完成后若开启 S3/MinIO 则再投递归档（避免与 DeleteLocalAfterArchive 竞态）
	sessID := updated.ID
	go func() {
		if s.opts.Store != nil {
			_, _ = s.opts.Store.IndexRecordingFile(store.RecordingTypeTTY, sessID, destPath)
		}
		if s.storageMgr != nil && s.storageMgr.IsS3Enabled() {
			relKey := fmt.Sprintf("tty/%s/%s/%s", safeAgent, monthDir, safeFile)
			s.storageMgr.EnqueueArchive(storage.ArchiveJob{
				ObjectKey: relKey,
				LocalPath: destPath,
				OnArchived: func(fullKey string, size int64, _ string) {
					_ = s.opts.Store.UpdateSessionStorageByUID(uid, store.StorageBackendS3, fullKey, size)
				},
			})
		}
	}()

	c.JSON(http.StatusOK, gin.H{
		"ok":         true,
		"session_id": updated.ID,
		"file_size":  written,
		"sha256":     gotSHA,
	})
}

func (s *Server) handleAgentGetRules(c *gin.Context) {
	pv, err := s.opts.Store.GetLatestPolicyVersion()
	if errors.Is(err, store.ErrNotFound) {
		raw, readErr := os.ReadFile(s.opts.RulesPath)
		if readErr != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "no policy available"})
			return
		}
		pv, err = s.opts.Store.EnsureInitialPolicy(raw)
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"version":  pv.Version,
		"sha256":   pv.SHA256,
		"raw_yaml": pv.RawYAML,
	})
}

func (s *Server) handleAgentRulesAck(c *gin.Context) {
	ag := currentAgent(c)
	var req struct {
		Version int64  `json:"version" binding:"required"`
		OK      bool   `json:"ok"`
		Error   string `json:"error"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if err := s.opts.Store.RecordAgentRuleAck(ag.AgentID, req.Version, req.OK, req.Error); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	status := "success"
	detail := fmt.Sprintf("策略热更新至 v%d 成功", req.Version)
	if !req.OK {
		status = "failed"
		detail = fmt.Sprintf("策略热更新至 v%d 失败: %s", req.Version, req.Error)
	}
	s.opts.Store.RecordOpLog(0, "agent:"+ag.Hostname, "agent", "AGENT_RULE_ACK", "agent:"+ag.AgentID, detail, c.ClientIP(), status)
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// ==================== Web 管理后台主机资产接口 ====================

func (s *Server) handleListAgents(c *gin.Context) {
	q := store.AgentQuery{
		Q:         c.Query("q"),
		GroupName: c.Query("group"),
		Status:    c.Query("status"),
	}
	items, err := s.opts.Store.ListAgents(q)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	desiredVer := s.opts.Store.LatestPolicyVersionNumber()

	var online, offline, disabled, lsmCount, synced int
	groupSet := make(map[string]struct{})
	for _, ag := range items {
		if ag.GroupName != "" {
			groupSet[ag.GroupName] = struct{}{}
		}
		switch ag.Status {
		case store.AgentStatusOnline:
			online++
		case store.AgentStatusDisabled:
			disabled++
		default:
			offline++
		}
		if ag.LSMExecActive {
			lsmCount++
		}
		if desiredVer > 0 && ag.RulesVersion >= desiredVer {
			synced++
		}
	}
	groups := make([]string, 0, len(groupSet))
	for g := range groupSet {
		groups = append(groups, g)
	}

	c.JSON(http.StatusOK, gin.H{
		"items":                 items,
		"desired_rules_version": desiredVer,
		"groups":                groups,
		"summary": gin.H{
			"total":      len(items),
			"online":     online,
			"offline":    offline,
			"disabled":   disabled,
			"lsm_active": lsmCount,
			"synced":     synced,
		},
	})
}

func (s *Server) handleGetEnrollInfo(c *gin.Context) {
	tok, err := s.opts.Store.GetOrCreateEnrollToken("")
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	scheme := "http"
	if c.Request.TLS != nil || strings.EqualFold(c.GetHeader("X-Forwarded-Proto"), "https") {
		scheme = "https"
	}
	serverURL := fmt.Sprintf("%s://%s", scheme, c.Request.Host)
	c.JSON(http.StatusOK, gin.H{
		"enroll_token": tok,
		"server_url":   serverURL,
		"install_cmd":  fmt.Sprintf("sudo ./op-audit -mode agent -server-url %s -enroll-token %s -group default", serverURL, tok),
	})
}

func (s *Server) handleRotateEnrollToken(c *gin.Context) {
	tok, err := s.opts.Store.RotateEnrollToken()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	actor := currentUser(c)
	s.opts.Store.RecordOpLog(actor.ID, actor.Username, actor.Role, "ENROLL_TOKEN_ROTATE", "cluster", "轮换集群 Agent 注册密钥", c.ClientIP(), "success")
	c.JSON(http.StatusOK, gin.H{"enroll_token": tok})
}

func (s *Server) handleUpdateAgentAdmin(c *gin.Context) {
	id, err := parseUintParam(c, "id")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid agent id"})
		return
	}
	var req struct {
		GroupName *string `json:"group_name"`
		Disabled  *bool   `json:"disabled"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	updated, err := s.opts.Store.UpdateAgentAdmin(id, req.GroupName, req.Disabled)
	if errors.Is(err, store.ErrNotFound) {
		c.JSON(http.StatusNotFound, gin.H{"error": "节点不存在"})
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	actor := currentUser(c)
	s.opts.Store.RecordOpLog(actor.ID, actor.Username, actor.Role, "AGENT_UPDATE", "agent:"+updated.AgentID,
		fmt.Sprintf("更新节点 hostname=%s group=%s status=%s", updated.Hostname, updated.GroupName, updated.Status),
		c.ClientIP(), "success")
	c.JSON(http.StatusOK, gin.H{"agent": updated})
}

func (s *Server) handleDeleteAgent(c *gin.Context) {
	id, err := parseUintParam(c, "id")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid agent id"})
		return
	}
	ag, err := s.opts.Store.DeleteAgent(id)
	if errors.Is(err, store.ErrNotFound) {
		c.JSON(http.StatusNotFound, gin.H{"error": "节点不存在"})
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	actor := currentUser(c)
	s.opts.Store.RecordOpLog(actor.ID, actor.Username, actor.Role, "AGENT_DELETE", "agent:"+ag.AgentID,
		fmt.Sprintf("移除节点 hostname=%s ip=%s", ag.Hostname, ag.IP), c.ClientIP(), "success")
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) handleListPolicyVersions(c *gin.Context) {
	versions, err := s.opts.Store.ListPolicyVersions(30)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": versions})
}
