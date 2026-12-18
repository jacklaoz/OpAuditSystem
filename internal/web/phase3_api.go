package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"op-audit/internal/protocols"
	"op-audit/internal/security"
	"op-audit/internal/store"

	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
)

type k8sExecTicket struct {
	ClusterID   uint
	Namespace   string
	Pod         string
	Container   string
	Shell       string
	Cols        int
	Rows        int
	WebUserID   uint
	WebUsername string
	ClientIP    string
	ExpiresAt   time.Time
}

type desktopTicket struct {
	AssetID     uint
	Width       int
	Height      int
	WebUsername string
	ClientIP    string
	ExpiresAt   time.Time
}

type phase3State struct {
	mu             sync.Mutex
	k8sTickets     map[string]k8sExecTicket
	desktopTickets map[string]desktopTicket
	upgrader       websocket.Upgrader
}

func newPhase3State() *phase3State {
	return &phase3State{
		k8sTickets:     make(map[string]k8sExecTicket),
		desktopTickets: make(map[string]desktopTicket),
		upgrader: websocket.Upgrader{
			ReadBufferSize:  32 * 1024,
			WriteBufferSize: 32 * 1024,
			CheckOrigin: func(r *http.Request) bool {
				origin := strings.TrimSpace(r.Header.Get("Origin"))
				return origin == "" || strings.HasPrefix(origin, "http://") || strings.HasPrefix(origin, "https://")
			},
		},
	}
}

func (s *Server) registerPhase3Routes(api, authed, admin *gin.RouterGroup) {
	// 一次性短期票据 WebSocket 端点
	api.GET("/k8s/ws", s.handleK8sExecWS)
	api.GET("/desktop/ws", s.handleDesktopWS)

	// 1. 数据库审计代理 (MySQL / PostgreSQL / Redis)
	authed.GET("/db/assets", s.handleListDBAssets)
	authed.POST("/db/assets/:id/execute", s.handleExecuteDBStatement)
	authed.GET("/db/audit", s.handleListDBAuditLogs)
	admin.POST("/db/assets", s.handleCreateDBAsset)
	admin.DELETE("/db/assets/:id", s.handleDeleteDBAsset)

	// 2. Kubernetes 容器终端审计
	authed.GET("/k8s/clusters", s.handleListK8sClusters)
	authed.GET("/k8s/clusters/:id/namespaces", s.handleListK8sNamespaces)
	authed.GET("/k8s/clusters/:id/pods", s.handleListK8sPods)
	authed.POST("/k8s/tickets", s.handleCreateK8sTicket)
	admin.POST("/k8s/clusters", s.handleCreateK8sCluster)
	admin.DELETE("/k8s/clusters/:id", s.handleDeleteK8sCluster)

	// 3. 图形桌面代理 (Windows RDP via guacd 方案A / Linux VNC 纯 Go)
	authed.GET("/desktop/assets", s.handleListDesktopAssets)
	authed.POST("/desktop/tickets", s.handleCreateDesktopTicket)
	authed.GET("/desktop/sessions", s.handleListDesktopSessions)
	authed.GET("/desktop/sessions/:id/recording", s.handleGetDesktopRecording)
	admin.POST("/desktop/assets", s.handleCreateDesktopAsset)
	admin.DELETE("/desktop/assets/:id", s.handleDeleteDesktopAsset)

	// 4. 批量运维作业 & 资产自动改密轮换（仅管理员）
	admin.GET("/ops/batch", s.handleListBatchJobs)
	admin.GET("/ops/batch/:id", s.handleGetBatchJob)
	admin.POST("/ops/batch", s.handleCreateBatchJob)
	admin.POST("/ssh/assets/:id/rotate", s.handleRotateSSHAssetCredential)
	admin.GET("/ops/rotations", s.handleListRotationLogs)
}

// ==================== 1. 数据库资产与 SQL/Redis 审计执行 ====================

func (s *Server) handleListDBAssets(c *gin.Context) {
	u := currentUser(c)
	items, err := s.opts.Store.ListDBAssets(u.Role == store.RoleAdmin)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": items})
}

func (s *Server) handleCreateDBAsset(c *gin.Context) {
	var req struct {
		Name           string `json:"name" binding:"required"`
		Engine         string `json:"engine" binding:"required"` // mysql | postgres | redis
		Host           string `json:"host" binding:"required"`
		Port           int    `json:"port"`
		DatabaseName   string `json:"database_name"`
		Username       string `json:"username"`
		Password       string `json:"password"`
		GroupName      string `json:"group_name"`
		AllowViewer    bool   `json:"allow_viewer"`
		BlockDangerous *bool  `json:"block_dangerous"`
		Description    string `json:"description"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请填写数据库名称、类型与地址"})
		return
	}
	eng := strings.ToLower(strings.TrimSpace(req.Engine))
	if eng != "mysql" && eng != "postgres" && eng != "redis" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "仅支持 mysql / postgres / redis"})
		return
	}
	port := req.Port
	if port <= 0 {
		switch eng {
		case "mysql":
			port = 3306
		case "postgres":
			port = 5432
		case "redis":
			port = 6379
		}
	}
	var encPass string
	if req.Password != "" {
		vKey, err := s.vaultKeyBytes()
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		encPass, err = security.EncryptSecret(vKey, req.Password)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
	}
	block := true
	if req.BlockDangerous != nil {
		block = *req.BlockDangerous
	}
	u := currentUser(c)
	asset := &store.DBAsset{
		Name:              strings.TrimSpace(req.Name),
		Engine:            eng,
		Host:              strings.TrimSpace(req.Host),
		Port:              port,
		DatabaseName:      strings.TrimSpace(req.DatabaseName),
		Username:          strings.TrimSpace(req.Username),
		EncryptedPassword: encPass,
		GroupName:         strings.TrimSpace(req.GroupName),
		AllowViewer:       req.AllowViewer,
		BlockDangerous:    block,
		Description:       strings.TrimSpace(req.Description),
		CreatedBy:         u.Username,
	}
	if asset.GroupName == "" {
		asset.GroupName = "default"
	}
	if err := s.opts.Store.CreateDBAsset(asset); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	s.opts.Store.RecordOpLog(u.ID, u.Username, u.Role, "DB_ASSET_CREATE", "db:"+asset.Name, fmt.Sprintf("%s %s:%d", asset.Engine, asset.Host, asset.Port), c.ClientIP(), "success")
	c.JSON(http.StatusCreated, gin.H{"asset": asset})
}

func (s *Server) handleDeleteDBAsset(c *gin.Context) {
	id, err := parseUintParam(c, "id")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid db asset id"})
		return
	}
	if err := s.opts.Store.DeleteDBAsset(id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": "数据库资产不存在"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) handleExecuteDBStatement(c *gin.Context) {
	id, err := parseUintParam(c, "id")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid db asset id"})
		return
	}
	asset, err := s.opts.Store.GetDBAssetByID(id)
	if errors.Is(err, store.ErrNotFound) {
		c.JSON(http.StatusNotFound, gin.H{"error": "数据库资产不存在"})
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	u := currentUser(c)
	if u.Role != store.RoleAdmin && !asset.AllowViewer {
		c.JSON(http.StatusForbidden, gin.H{"error": "无权访问该数据库资产"})
		return
	}
	var req struct {
		Statement string `json:"statement" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请输入要执行的 SQL / Redis 命令"})
		return
	}

	eval := protocols.EvaluateDBStatement(asset.Engine, req.Statement)
	auditLog := &store.DBAuditLog{
		AssetID:      asset.ID,
		AssetName:    asset.Name,
		Engine:       asset.Engine,
		Host:         asset.Host,
		DatabaseName: asset.DatabaseName,
		WebUsername:  u.Username,
		ClientIP:     c.ClientIP(),
		Statement:    req.Statement,
		RiskLevel:    eval.RiskLevel,
		MatchedRule:  eval.MatchedRule,
		Action:       eval.Action,
		ExecutedAt:   time.Now(),
	}

	if eval.Action == store.SSHCmdActionBlock && asset.BlockDangerous {
		auditLog.Status = "blocked"
		auditLog.ErrorMsg = eval.Reason
		_ = s.opts.Store.CreateDBAuditLog(auditLog)

		rnd, _ := store.RandomHex(5)
		ev := &store.AuditEvent{
			EventUID:   fmt.Sprintf("db-%d-%s", time.Now().UnixNano(), rnd),
			AgentID:    "db-audit-proxy",
			Hostname:   asset.Name,
			HostIP:     asset.Host,
			EventType:  "BLOCKED",
			Source:     "db:" + asset.Engine + "(BLOCK)",
			RuleID:     eval.MatchedRule,
			Severity:   eval.RiskLevel,
			Action:     "KILL",
			Username:   u.Username,
			TTYName:    asset.Engine,
			Binary:     asset.Engine,
			Target:     req.Statement,
			OccurredAt: time.Now(),
		}
		_ = s.opts.Store.CreateAuditEvent(ev)
		s.NotifyAuditEvent(ev)

		c.JSON(http.StatusForbidden, gin.H{
			"error":        fmt.Sprintf("高危数据库操作已被拦截 [%s]: %s", eval.MatchedRule, eval.Reason),
			"blocked":      true,
			"matched_rule": eval.MatchedRule,
			"risk_level":   eval.RiskLevel,
		})
		return
	}

	vKey, _ := s.vaultKeyBytes()
	plainPass, _ := security.DecryptSecret(vKey, asset.EncryptedPassword)
	res, execErr := protocols.ExecuteDBStatement(c.Request.Context(), asset, plainPass, req.Statement)
	plainPass = ""
	if execErr != nil {
		auditLog.Status = "failed"
		auditLog.ErrorMsg = execErr.Error()
		_ = s.opts.Store.CreateDBAuditLog(auditLog)
		c.JSON(http.StatusBadRequest, gin.H{"error": execErr.Error()})
		return
	}

	auditLog.Status = "success"
	auditLog.DurationMs = res.DurationMs
	auditLog.RowCount = res.AffectedRows
	_ = s.opts.Store.CreateDBAuditLog(auditLog)

	now := time.Now()
	_, _ = s.opts.Store.UpdateDBAsset(asset.ID, map[string]any{"last_connected_at": &now})
	c.JSON(http.StatusOK, gin.H{
		"result":     res,
		"risk_level": eval.RiskLevel,
		"action":     eval.Action,
	})
}

func (s *Server) handleListDBAuditLogs(c *gin.Context) {
	page, _ := strconv.Atoi(c.Query("page"))
	pageSize, _ := strconv.Atoi(c.Query("page_size"))
	var assetID *uint
	if raw := strings.TrimSpace(c.Query("asset_id")); raw != "" {
		if n, err := strconv.ParseUint(raw, 10, 64); err == nil && n > 0 {
			u := uint(n)
			assetID = &u
		}
	}
	items, total, err := s.opts.Store.ListDBAuditLogs(store.DBAuditQuery{
		Q:           c.Query("q"),
		AssetID:     assetID,
		Engine:      c.Query("engine"),
		Action:      c.Query("action"),
		Status:      c.Query("status"),
		WebUsername: c.Query("web_username"),
		Page:        page,
		PageSize:    pageSize,
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": items, "total": total, "page": max(1, page), "page_size": max(20, pageSize)})
}

// ==================== 2. Kubernetes 集群与容器终端 Exec ====================

func (s *Server) handleListK8sClusters(c *gin.Context) {
	u := currentUser(c)
	items, err := s.opts.Store.ListK8sClusters(u.Role == store.RoleAdmin)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": items})
}

func (s *Server) handleCreateK8sCluster(c *gin.Context) {
	var req struct {
		Name             string `json:"name" binding:"required"`
		APIServer        string `json:"api_server"`
		Kubeconfig       string `json:"kubeconfig" binding:"required"`
		DefaultNamespace string `json:"default_namespace"`
		AllowViewer      bool   `json:"allow_viewer"`
		BlockDangerous   *bool  `json:"block_dangerous"`
		Description      string `json:"description"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请填写集群名称和 kubeconfig 内容"})
		return
	}
	kc, err := protocols.ParseKubeconfig(req.Kubeconfig, req.APIServer)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	vKey, err := s.vaultKeyBytes()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	encKC, err := security.EncryptSecret(vKey, req.Kubeconfig)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	block := true
	if req.BlockDangerous != nil {
		block = *req.BlockDangerous
	}
	ns := strings.TrimSpace(req.DefaultNamespace)
	if ns == "" {
		ns = "default"
	}
	u := currentUser(c)
	cluster := &store.K8sCluster{
		Name:                strings.TrimSpace(req.Name),
		APIServer:           kc.Server,
		EncryptedKubeconfig: encKC,
		DefaultNamespace:    ns,
		AllowViewer:         req.AllowViewer,
		BlockDangerous:      block,
		Description:         strings.TrimSpace(req.Description),
		CreatedBy:           u.Username,
	}
	if err := s.opts.Store.CreateK8sCluster(cluster); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusCreated, gin.H{"cluster": cluster})
}

func (s *Server) handleDeleteK8sCluster(c *gin.Context) {
	id, err := parseUintParam(c, "id")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid cluster id"})
		return
	}
	if err := s.opts.Store.DeleteK8sCluster(id); err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "K8s 集群不存在"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) handleListK8sNamespaces(c *gin.Context) {
	id, err := parseUintParam(c, "id")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid cluster id"})
		return
	}
	cl, err := s.opts.Store.GetK8sClusterByID(id)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "K8s 集群不存在"})
		return
	}
	u := currentUser(c)
	if u.Role != store.RoleAdmin && !cl.AllowViewer {
		c.JSON(http.StatusForbidden, gin.H{"error": "无权访问该 K8s 集群"})
		return
	}
	vKey, _ := s.vaultKeyBytes()
	rawKC, _ := security.DecryptSecret(vKey, cl.EncryptedKubeconfig)
	nss, err := protocols.ListK8sNamespaces(c.Request.Context(), rawKC, cl.APIServer)
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": nss})
}

func (s *Server) handleListK8sPods(c *gin.Context) {
	id, err := parseUintParam(c, "id")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid cluster id"})
		return
	}
	cl, err := s.opts.Store.GetK8sClusterByID(id)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "K8s 集群不存在"})
		return
	}
	u := currentUser(c)
	if u.Role != store.RoleAdmin && !cl.AllowViewer {
		c.JSON(http.StatusForbidden, gin.H{"error": "无权访问该 K8s 集群"})
		return
	}
	ns := strings.TrimSpace(c.Query("namespace"))
	if ns == "" {
		ns = cl.DefaultNamespace
	}
	vKey, _ := s.vaultKeyBytes()
	rawKC, _ := security.DecryptSecret(vKey, cl.EncryptedKubeconfig)
	pods, err := protocols.ListK8sPods(c.Request.Context(), rawKC, cl.APIServer, ns)
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": pods, "namespace": ns})
}

func (s *Server) handleCreateK8sTicket(c *gin.Context) {
	var req struct {
		ClusterID uint   `json:"cluster_id" binding:"required"`
		Namespace string `json:"namespace" binding:"required"`
		Pod       string `json:"pod" binding:"required"`
		Container string `json:"container"`
		Shell     string `json:"shell"`
		Cols      int    `json:"cols"`
		Rows      int    `json:"rows"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "参数不完整"})
		return
	}
	cl, err := s.opts.Store.GetK8sClusterByID(req.ClusterID)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "K8s 集群不存在"})
		return
	}
	u := currentUser(c)
	if u.Role != store.RoleAdmin && !cl.AllowViewer {
		c.JSON(http.StatusForbidden, gin.H{"error": "无权接入该 K8s 集群容器终端"})
		return
	}
	tk, _ := store.RandomHex(20)
	s.p3.mu.Lock()
	s.p3.k8sTickets[tk] = k8sExecTicket{
		ClusterID:   cl.ID,
		Namespace:   req.Namespace,
		Pod:         req.Pod,
		Container:   req.Container,
		Shell:       req.Shell,
		Cols:        req.Cols,
		Rows:        req.Rows,
		WebUserID:   u.ID,
		WebUsername: u.Username,
		ClientIP:    c.ClientIP(),
		ExpiresAt:   time.Now().Add(45 * time.Second),
	}
	s.p3.mu.Unlock()
	c.JSON(http.StatusOK, gin.H{"ticket": tk})
}

func (s *Server) handleK8sExecWS(c *gin.Context) {
	tkID := strings.TrimSpace(c.Query("ticket"))
	s.p3.mu.Lock()
	tk, ok := s.p3.k8sTickets[tkID]
	delete(s.p3.k8sTickets, tkID)
	s.p3.mu.Unlock()
	if !ok || time.Now().After(tk.ExpiresAt) {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid or expired k8s exec ticket"})
		return
	}
	cl, err := s.opts.Store.GetK8sClusterByID(tk.ClusterID)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "cluster not found"})
		return
	}
	vKey, _ := s.vaultKeyBytes()
	rawKC, _ := security.DecryptSecret(vKey, cl.EncryptedKubeconfig)
	ws, err := s.p3.upgrader.Upgrade(c.Writer, c.Request, nil)
	if err != nil {
		return
	}
	protocols.BridgeK8sPodExecWS(ws, protocols.K8sExecParams{
		Cluster:       cl,
		RawKubeconfig: rawKC,
		Namespace:     tk.Namespace,
		Pod:           tk.Pod,
		Container:     tk.Container,
		Shell:         tk.Shell,
		WebUserID:     tk.WebUserID,
		WebUsername:   tk.WebUsername,
		ClientIP:      tk.ClientIP,
		Cols:          tk.Cols,
		Rows:          tk.Rows,
		RecordsDir:    s.opts.RecordsDir,
		RulesPath:     s.opts.RulesPath,
		Store:         s.opts.Store,
		StorageMgr:    s.storageMgr,
		Notifier:      s.notifier,
	})
}

// ==================== 3. 图形桌面代理 (Windows RDP via guacd 方案A / Linux VNC 纯 Go) ====================

func (s *Server) handleListDesktopAssets(c *gin.Context) {
	u := currentUser(c)
	items, err := s.opts.Store.ListDesktopAssets(u.Role == store.RoleAdmin)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": items, "default_guacd_addr": s.opts.GuacdAddr})
}

func (s *Server) handleCreateDesktopAsset(c *gin.Context) {
	var req struct {
		Name         string `json:"name" binding:"required"`
		Protocol     string `json:"protocol" binding:"required"` // rdp | vnc
		Host         string `json:"host" binding:"required"`
		Port         int    `json:"port"`
		Username     string `json:"username"`
		Password     string `json:"password"`
		Domain       string `json:"domain"`
		SecurityMode string `json:"security_mode"`
		GuacdAddr    string `json:"guacd_addr"`
		GroupName    string `json:"group_name"`
		AllowViewer  bool   `json:"allow_viewer"`
		Description  string `json:"description"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请填写桌面名称、协议与地址"})
		return
	}
	proto := strings.ToLower(strings.TrimSpace(req.Protocol))
	if proto != "rdp" && proto != "vnc" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "协议仅支持 rdp 或 vnc"})
		return
	}
	if err := protocols.ValidateGuacdAddr(req.GuacdAddr); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	port := req.Port
	if port <= 0 {
		if proto == "rdp" {
			port = 3389
		} else {
			port = 5900
		}
	}
	var encPass string
	if req.Password != "" {
		vKey, _ := s.vaultKeyBytes()
		encPass, _ = security.EncryptSecret(vKey, req.Password)
	}
	secMode := strings.TrimSpace(req.SecurityMode)
	if secMode == "" {
		secMode = "any"
	}
	u := currentUser(c)
	asset := &store.DesktopAsset{
		Name:              strings.TrimSpace(req.Name),
		Protocol:          proto,
		Host:              strings.TrimSpace(req.Host),
		Port:              port,
		Username:          strings.TrimSpace(req.Username),
		EncryptedPassword: encPass,
		Domain:            strings.TrimSpace(req.Domain),
		SecurityMode:      secMode,
		GuacdAddr:         strings.TrimSpace(req.GuacdAddr),
		GroupName:         strings.TrimSpace(req.GroupName),
		AllowViewer:       req.AllowViewer,
		Description:       strings.TrimSpace(req.Description),
		CreatedBy:         u.Username,
	}
	if asset.GroupName == "" {
		asset.GroupName = "default"
	}
	if err := s.opts.Store.CreateDesktopAsset(asset); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusCreated, gin.H{"asset": asset})
}

func (s *Server) handleDeleteDesktopAsset(c *gin.Context) {
	id, err := parseUintParam(c, "id")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid desktop asset id"})
		return
	}
	if err := s.opts.Store.DeleteDesktopAsset(id); err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "图形桌面资产不存在"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) handleCreateDesktopTicket(c *gin.Context) {
	var req struct {
		AssetID uint `json:"asset_id" binding:"required"`
		Width   int  `json:"width"`
		Height  int  `json:"height"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "缺少 asset_id"})
		return
	}
	asset, err := s.opts.Store.GetDesktopAssetByID(req.AssetID)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "图形桌面资产不存在"})
		return
	}
	u := currentUser(c)
	if u.Role != store.RoleAdmin && !asset.AllowViewer {
		c.JSON(http.StatusForbidden, gin.H{"error": "无权连接该图形桌面资产"})
		return
	}
	tk, _ := store.RandomHex(20)
	s.p3.mu.Lock()
	s.p3.desktopTickets[tk] = desktopTicket{
		AssetID:     asset.ID,
		Width:       req.Width,
		Height:      req.Height,
		WebUsername: u.Username,
		ClientIP:    c.ClientIP(),
		ExpiresAt:   time.Now().Add(45 * time.Second),
	}
	s.p3.mu.Unlock()
	c.JSON(http.StatusOK, gin.H{"ticket": tk, "protocol": asset.Protocol})
}

func (s *Server) handleDesktopWS(c *gin.Context) {
	tkID := strings.TrimSpace(c.Query("ticket"))
	s.p3.mu.Lock()
	tk, ok := s.p3.desktopTickets[tkID]
	delete(s.p3.desktopTickets, tkID)
	s.p3.mu.Unlock()
	if !ok || time.Now().After(tk.ExpiresAt) {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid or expired desktop ticket"})
		return
	}
	asset, err := s.opts.Store.GetDesktopAssetByID(tk.AssetID)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "desktop asset not found"})
		return
	}
	vKey, _ := s.vaultKeyBytes()
	plainPass, _ := security.DecryptSecret(vKey, asset.EncryptedPassword)

	ws, err := s.p3.upgrader.Upgrade(c.Writer, c.Request, nil)
	if err != nil {
		return
	}
	params := protocols.DesktopBridgeParams{
		Asset:         asset,
		PlainPassword: plainPass,
		DefaultGuacd:  s.opts.GuacdAddr,
		WebUsername:   tk.WebUsername,
		ClientIP:      tk.ClientIP,
		Width:         tk.Width,
		Height:        tk.Height,
		RecordsDir:    s.opts.RecordsDir,
		Store:         s.opts.Store,
		StorageMgr:    s.storageMgr,
	}
	if asset.Protocol == "vnc" {
		protocols.BridgeVNCWS(c.Request.Context(), ws, params)
	} else {
		protocols.BridgeGuacdRDPWS(c.Request.Context(), ws, params)
	}
}

func (s *Server) handleListDesktopSessions(c *gin.Context) {
	items, err := s.opts.Store.ListDesktopSessions(100)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": items})
}

func (s *Server) handleGetDesktopRecording(c *gin.Context) {
	id, err := parseUintParam(c, "id")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid desktop session id"})
		return
	}
	sess, err := s.opts.Store.GetDesktopSessionByID(id)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "录屏会话不存在"})
		return
	}
	rc, src, sz, err := s.storageMgr.OpenStream(c.Request.Context(), []string{sess.RecordingPath}, sess.StorageBackend, sess.StorageKey)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "录屏文件不存在"})
		return
	}
	defer rc.Close()
	c.Header("X-Recording-Storage", src)
	c.Header("Content-Type", "application/gzip")
	c.Header("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filepath.Base(sess.RecordingPath)))
	if sz > 0 {
		c.Header("Content-Length", strconv.FormatInt(sz, 10))
	}
	c.Status(http.StatusOK)
	_, _ = io.Copy(c.Writer, rc)
}

// ==================== 4. 批量运维作业 & 资产自动改密轮换 ====================

func (s *Server) handleListBatchJobs(c *gin.Context) {
	items, err := s.opts.Store.ListBatchJobs(50)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": items})
}

func (s *Server) handleGetBatchJob(c *gin.Context) {
	id, err := parseUintParam(c, "id")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid job id"})
		return
	}
	job, results, err := s.opts.Store.GetBatchJobWithResults(id)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "批量作业不存在"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"job": job, "results": results})
}

func (s *Server) handleCreateBatchJob(c *gin.Context) {
	var req struct {
		Name     string `json:"name"`
		JobType  string `json:"job_type"` // command | script
		Content  string `json:"content" binding:"required"`
		AssetIDs []uint `json:"asset_ids" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil || len(req.AssetIDs) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请选择至少一台目标主机并填写执行命令或脚本"})
		return
	}
	u := currentUser(c)
	idsJSON, _ := json.Marshal(req.AssetIDs)
	rnd, _ := store.RandomHex(5)
	jobUID := fmt.Sprintf("batch-%d-%s", time.Now().Unix(), rnd)
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = "批量命令作业 " + time.Now().Format("15:04:05")
	}
	jobType := strings.ToLower(strings.TrimSpace(req.JobType))
	if jobType != "script" {
		jobType = "command"
	}

	// 安全熔断预检：任何一行命中 rules.yaml 高危规则立即拦截全任务
	if badLine, ruleID, sev, blocked := protocols.ValidateBatchContent(s.opts.RulesPath, req.Content); blocked {
		now := time.Now()
		job := &store.BatchJob{
			JobUID:       jobUID,
			Name:         name,
			JobType:      jobType,
			Content:      req.Content,
			AssetIDsJSON: string(idsJSON),
			TotalTargets: len(req.AssetIDs),
			BlockedCount: len(req.AssetIDs),
			Status:       "blocked",
			CreatedBy:    u.Username,
			StartedAt:    now,
			FinishedAt:   &now,
		}
		_ = s.opts.Store.CreateBatchJob(job)
		ev := &store.AuditEvent{
			EventUID:   fmt.Sprintf("batch-%d-%s", now.UnixNano(), rnd),
			AgentID:    "batch-ops",
			Hostname:   fmt.Sprintf("%d-hosts", len(req.AssetIDs)),
			EventType:  "BLOCKED",
			Source:     "ops:batch(BLOCK)",
			RuleID:     ruleID,
			Severity:   sev,
			Action:     "KILL",
			Username:   u.Username,
			Binary:     "batch",
			Target:     badLine,
			OccurredAt: now,
		}
		_ = s.opts.Store.CreateAuditEvent(ev)
		s.NotifyAuditEvent(ev)
		c.JSON(http.StatusForbidden, gin.H{
			"error":        protocols.FormatBatchBlockedMessage(badLine, ruleID),
			"blocked":      true,
			"matched_rule": ruleID,
			"job":          job,
		})
		return
	}

	assets := make([]store.SSHAsset, 0, len(req.AssetIDs))
	for _, aid := range req.AssetIDs {
		if a, err := s.opts.Store.GetSSHAssetByID(aid); err == nil {
			assets = append(assets, *a)
		}
	}
	if len(assets) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "未找到有效的目标 SSH 资产"})
		return
	}

	job := &store.BatchJob{
		JobUID:       jobUID,
		Name:         name,
		JobType:      jobType,
		Content:      req.Content,
		AssetIDsJSON: string(idsJSON),
		TotalTargets: len(assets),
		Status:       "running",
		CreatedBy:    u.Username,
		StartedAt:    time.Now(),
	}
	if err := s.opts.Store.CreateBatchJob(job); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	s.opts.Store.RecordOpLog(u.ID, u.Username, u.Role, "BATCH_JOB_RUN", "batch:"+job.JobUID,
		fmt.Sprintf("批量下发 %d 台主机 (%s)", len(assets), job.Name), c.ClientIP(), "success")

	// 支持同步等待 (?sync=1) 或后台异步执行
	if c.Query("sync") == "1" {
		protocols.RunBatchJob(c.Request.Context(), s.opts.Store, s.sshMgr, s.notifier, job, assets)
		finalJob, results, _ := s.opts.Store.GetBatchJobWithResults(job.ID)
		c.JSON(http.StatusOK, gin.H{"job": finalJob, "results": results})
		return
	}
	go protocols.RunBatchJob(context.Background(), s.opts.Store, s.sshMgr, s.notifier, job, assets)
	c.JSON(http.StatusAccepted, gin.H{"job": job})
}

func (s *Server) handleRotateSSHAssetCredential(c *gin.Context) {
	id, err := parseUintParam(c, "id")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid asset id"})
		return
	}
	asset, err := s.opts.Store.GetSSHAssetByID(id)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "SSH 资产不存在"})
		return
	}
	var req struct {
		RotationType string `json:"rotation_type"` // password | ssh_key
	}
	_ = c.ShouldBindJSON(&req)
	u := currentUser(c)
	logRec, rotErr := protocols.RotateAssetCredential(c.Request.Context(), s.opts.Store, s.sshMgr, asset, req.RotationType, u.Username)
	if rotErr != nil {
		s.opts.Store.RecordOpLog(u.ID, u.Username, u.Role, "CRED_ROTATE", "asset:"+asset.Name, rotErr.Error(), c.ClientIP(), "failed")
		c.JSON(http.StatusBadGateway, gin.H{"ok": false, "error": rotErr.Error(), "log": logRec})
		return
	}
	s.opts.Store.RecordOpLog(u.ID, u.Username, u.Role, "CRED_ROTATE", "asset:"+asset.Name, logRec.Message, c.ClientIP(), "success")
	c.JSON(http.StatusOK, gin.H{"ok": true, "log": logRec})
}

func (s *Server) handleListRotationLogs(c *gin.Context) {
	items, err := s.opts.Store.ListCredentialRotationLogs(100)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": items})
}
