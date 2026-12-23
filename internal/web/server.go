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
	"io/fs"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"op-audit/internal/notify"
	"op-audit/internal/rules"
	"op-audit/internal/security"
	"op-audit/internal/siem"
	"op-audit/internal/sshbastion"
	"op-audit/internal/storage"
	"op-audit/internal/store"
	"op-audit/internal/tunnel"
	"op-audit/internal/wireguard"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
)

const (
	ctxUserKey = "auth_user"
)

type EngineStatus struct {
	AgentAttached  bool     `json:"agent_attached"`
	WebOnly        bool     `json:"web_only"`
	LSMMode        string   `json:"lsm_mode"`
	LSMExecActive  bool     `json:"lsm_exec_active"`
	LSMVFSActive   bool     `json:"lsm_vfs_active"`
	LSMScope       string   `json:"lsm_scope"`
	AttachedHooks  []string `json:"attached_hooks"`
	RecordingOn    bool     `json:"recording_enabled"`
	KernelLSMActive string    `json:"kernel_lsm_active"`
	Hostname        string    `json:"hostname"`
	ServerOS        string    `json:"server_os"`
	ServerArch      string    `json:"server_arch"`
	FirewallBackend string    `json:"firewall_backend"`
	StartedAt       time.Time `json:"started_at"`
}

type ServerOptions struct {
	Store          *store.Store
	StorageMgr     *storage.Manager
	RulesPath      string
	RecordsDir     string
	JWTSecret      string
	MetricsToken   string // 可选：Prometheus /metrics Bearer 采集令牌（留空则仅限本机 127.0.0.1 或有效管理员 JWT 访问）
	SSHGatewayAddr string // 可选：原生 SSH 代理网关监听地址（如 ":2222"，留空则不启用）
	GuacdAddr      string // 可选：Windows RDP 代理 guacd 地址（默认 "127.0.0.1:4822"）
	WebFS          fs.FS  // 嵌入的 web/dist 文件系统
	WebDistDir     string // 可选：本地磁盘目录覆盖（开发调试用）
	StatusFunc     func() EngineStatus
	ReloadFunc     func(cfg *rules.RuleConfig) error
	FlushSession   func(sessionKey string)
}

type Server struct {
	opts       ServerOptions
	router     *gin.Engine
	jwtSecret  []byte
	rulesMu    sync.Mutex
	storageMgr *storage.Manager
	tunnelHub  *tunnel.Hub
	notifier   *notify.Dispatcher
	siemExp    *siem.Exporter
	sshMgr     *sshbastion.Manager
	sshGateway *sshbastion.GatewayServer
	loginGuard *security.LoginGuard
	authState  *phase2AuthState
	p3         *phase3State
	wgMgr      *wireguard.Manager
	indexer    *searchIndexer
	startedAt  time.Time
}

type authClaims struct {
	UserID   uint   `json:"uid"`
	Username string `json:"username"`
	Role     string `json:"role"`
	Scope    string `json:"scope,omitempty"` // "" / "session" = 完整会话令牌; "mfa" = 仅限 MFA 验证前预认证令牌
	jwt.RegisteredClaims
}

func NewServer(opts ServerOptions) *Server {
	gin.SetMode(gin.ReleaseMode)
	r := gin.New()
	r.Use(gin.Recovery())
	r.Use(securityHeadersMiddleware())

	sm := opts.StorageMgr
	if sm == nil {
		sm, _ = storage.NewManager(storage.Config{
			Backend:  storage.BackendLocal,
			LocalDir: opts.RecordsDir,
		})
	}

	s := &Server{
		opts:       opts,
		router:     r,
		jwtSecret:  []byte(opts.JWTSecret),
		storageMgr: sm,
		tunnelHub:  tunnel.NewHub(),
		loginGuard: security.NewLoginGuard(6, 5*time.Minute, 60*time.Second),
		authState:  newPhase2AuthState(),
		p3:         newPhase3State(),
		startedAt:  time.Now(),
	}
	if opts.Store != nil {
		s.notifier = notify.NewDispatcher(opts.Store)
		s.siemExp = siem.NewExporter(opts.Store)
		s.notifier.SetSIEMHook(s.siemExp.Enqueue)
		s.wgMgr = wireguard.NewManager(opts.Store, s.notifier)
		s.indexer = newSearchIndexer(s)
		if mgr, err := sshbastion.NewManager(opts.Store, opts.RecordsDir, opts.RulesPath, s.tunnelHub, s.notifier, s.storageMgr); err == nil {
			s.sshMgr = mgr
			if addr := strings.TrimSpace(opts.SSHGatewayAddr); addr != "" {
				gw, gwErr := mgr.StartGateway(addr)
				if gwErr != nil {
					log.Printf("[SSH-GATEWAY WARN] start native SSH gateway on %s failed: %v", addr, gwErr)
				} else {
					s.sshGateway = gw
				}
			}
		}
	}
	s.registerRoutes()
	return s
}

func (s *Server) StorageManager() *storage.Manager {
	return s.storageMgr
}

func (s *Server) SSHGatewayAddr() string {
	if s.sshGateway != nil {
		return s.sshGateway.Addr()
	}
	return ""
}

func (s *Server) NotifyAuditEvent(ev *store.AuditEvent) {
	if s.notifier != nil && ev != nil {
		s.notifier.DispatchAuditEvent(ev)
	}
}

func (s *Server) Close() {
	if s.sshGateway != nil {
		_ = s.sshGateway.Close()
	}
	if s.sshMgr != nil {
		s.sshMgr.CloseAll()
	}
	if s.tunnelHub != nil {
		s.tunnelHub.CloseAll()
	}
	if s.notifier != nil {
		s.notifier.Close()
	}
	if s.siemExp != nil {
		s.siemExp.Close()
	}
	if s.wgMgr != nil {
		s.wgMgr.Close()
	}
	if s.indexer != nil {
		s.indexer.Close()
	}
	if s.storageMgr != nil {
		s.storageMgr.Close()
	}
}

func (s *Server) Engine() *gin.Engine {
	return s.router
}

func securityHeadersMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Header("X-Content-Type-Options", "nosniff")
		c.Header("X-Frame-Options", "DENY")
		c.Header("Referrer-Policy", "same-origin")
		c.Next()
	}
}

func (s *Server) registerRoutes() {
	api := s.router.Group("/api/v1")
	{
		api.GET("/health", s.handleHealth)
		api.POST("/auth/login", s.handleLogin)

		authed := api.Group("")
		authed.Use(s.authMiddleware())
		{
			authed.GET("/auth/me", s.handleMe)
			authed.POST("/auth/password", s.handleChangePassword)
			authed.POST("/auth/logout", s.handleLogout)

			authed.GET("/dashboard/stats", s.handleDashboardStats)

			authed.GET("/sessions", s.handleListSessions)
			authed.GET("/sessions/:id", s.handleGetSession)
			authed.GET("/sessions/:id/cast", s.handleGetSessionCast)
			authed.GET("/sessions/:id/transcript", s.handleGetSessionTranscript)

			authed.GET("/events", s.handleListEvents)
			authed.GET("/events/export", s.handleExportEvents)

			authed.GET("/rules", s.handleGetRules)
			authed.GET("/oplogs", s.handleListOpLogs)

			admin := authed.Group("")
			admin.Use(s.requireAdmin())
			{
				admin.PUT("/events/:id/status", s.handleUpdateEventStatus)

				admin.DELETE("/sessions/:id", s.handleDeleteSession)
				admin.POST("/sessions/resync", s.handleResyncSessions)

				admin.PUT("/rules", s.handleUpdateRules)
				admin.POST("/rules/reload", s.handleReloadRules)

				admin.GET("/users", s.handleListUsers)
				admin.POST("/users", s.handleCreateUser)
				admin.PUT("/users/:id", s.handleUpdateUser)
				admin.DELETE("/users/:id", s.handleDeleteUser)
			}

			s.registerAgentRoutes(api, authed, admin)
			s.registerSSHRoutes(api, authed, admin)
			s.registerStorageRoutes(authed, admin)
			s.registerPhase2Routes(api, authed, admin)
			s.registerPhase3Routes(api, authed, admin)
			s.registerPhase4WireGuardRoutes(authed, admin)
			s.registerSearchRoutes(authed, admin)
			s.registerSIEMRoutes(admin)
		}
	}

	s.registerMetricsRoute()
	s.registerStaticSPA()
}

func (s *Server) registerStaticSPA() {
	var staticFS fs.FS
	if s.opts.WebDistDir != "" {
		staticFS = os.DirFS(s.opts.WebDistDir)
	} else if s.opts.WebFS != nil {
		if sub, err := fs.Sub(s.opts.WebFS, "web/dist"); err == nil {
			staticFS = sub
		} else {
			staticFS = s.opts.WebFS
		}
	}

	s.router.NoRoute(func(c *gin.Context) {
		if strings.HasPrefix(c.Request.URL.Path, "/api/") {
			c.JSON(http.StatusNotFound, gin.H{"error": "api route not found"})
			return
		}
		if staticFS == nil {
			c.String(http.StatusServiceUnavailable, "Web UI assets not built. Run `make frontend`.")
			return
		}

		reqPath := strings.TrimPrefix(filepath.Clean(c.Request.URL.Path), "/")
		if reqPath != "" && reqPath != "." && reqPath != "index.html" {
			if f, err := staticFS.Open(reqPath); err == nil {
				defer f.Close()
				if st, err := f.Stat(); err == nil && !st.IsDir() {
					c.FileFromFS(reqPath, http.FS(staticFS))
					return
				}
			}
		}
		// 首页及所有 React Router SPA 路由直接返回 index.html（避免 http.FileServer 对 index.html 的 301 重定向）
		indexBytes, err := fs.ReadFile(staticFS, "index.html")
		if err != nil {
			c.String(http.StatusServiceUnavailable, "Web UI index.html missing. Run `make frontend`.")
			return
		}
		c.Data(http.StatusOK, "text/html; charset=utf-8", indexBytes)
	})
}

// ==================== 认证与 RBAC 中间件 ====================

func (s *Server) signToken(u *store.User) (string, error) {
	now := time.Now()
	claims := authClaims{
		UserID:   u.ID,
		Username: u.Username,
		Role:     u.Role,
		RegisteredClaims: jwt.RegisteredClaims{
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(24 * time.Hour)),
			Subject:   strconv.FormatUint(uint64(u.ID), 10),
		},
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return tok.SignedString(s.jwtSecret)
}

func (s *Server) authMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		raw := ""
		authHeader := c.GetHeader("Authorization")
		if strings.HasPrefix(authHeader, "Bearer ") {
			raw = strings.TrimSpace(strings.TrimPrefix(authHeader, "Bearer "))
		}
		if raw == "" {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "missing authorization token"})
			return
		}

		var claims authClaims
		tok, err := jwt.ParseWithClaims(raw, &claims, func(token *jwt.Token) (any, error) {
			if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
				return nil, fmt.Errorf("unexpected signing method")
			}
			return s.jwtSecret, nil
		})
		if err != nil || !tok.Valid || claims.Scope == "mfa" {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "invalid or expired token"})
			return
		}

		// 实时核验数据库中的账号状态与最新角色（禁用或降级即时生效）
		u, err := s.opts.Store.GetUserByID(claims.UserID)
		if err != nil || !u.Enabled {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "account disabled or removed"})
			return
		}
		c.Set(ctxUserKey, u)
		c.Next()
	}
}

func (s *Server) requireAdmin() gin.HandlerFunc {
	return func(c *gin.Context) {
		u := currentUser(c)
		if u == nil || u.Role != store.RoleAdmin {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "需要管理员权限"})
			return
		}
		c.Next()
	}
}

func currentUser(c *gin.Context) *store.User {
	v, ok := c.Get(ctxUserKey)
	if !ok {
		return nil
	}
	u, _ := v.(*store.User)
	return u
}

func (s *Server) engineStatus() EngineStatus {
	var st EngineStatus
	if s.opts.StatusFunc != nil {
		st = s.opts.StatusFunc()
	} else {
		st = EngineStatus{
			WebOnly:  true,
			Hostname: s.opts.Store.Hostname(),
		}
	}
	if st.ServerOS == "" {
		st.ServerOS = runtime.GOOS
	}
	if st.ServerArch == "" {
		st.ServerArch = runtime.GOARCH
	}
	if st.FirewallBackend == "" {
		st.FirewallBackend = wireguard.FirewallBackend()
	}
	return st
}

// ==================== 认证接口 ====================

func (s *Server) handleHealth(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{
		"status":           "ok",
		"os":               runtime.GOOS,
		"arch":             runtime.GOARCH,
		"firewall_backend": wireguard.FirewallBackend(),
		"time":             time.Now().Format(time.RFC3339),
	})
}

func (s *Server) handleLogin(c *gin.Context) {
	var req struct {
		Username string `json:"username" binding:"required"`
		Password string `json:"password" binding:"required"`
		TOTPCode string `json:"totp_code"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请输入用户名和密码"})
		return
	}

	ip := c.ClientIP()
	guardKey := strings.ToLower(strings.TrimSpace(req.Username)) + "@" + ip
	if lErr := s.loginGuard.Check(guardKey); lErr != nil {
		c.JSON(http.StatusTooManyRequests, gin.H{"error": lErr.Error()})
		return
	}

	var u *store.User
	var authSource = "local"
	localUser, err := s.opts.Store.GetUserByUsername(req.Username)
	if err == nil && store.VerifyPassword(localUser.PasswordHash, req.Password) {
		u = localUser
	} else {
		// 本地认证失败时，若后台已启用 LDAP/AD，自动尝试 LDAP 认证并同步用户
		authCfg := s.opts.Store.GetAuthSecuritySettings()
		if authCfg.LDAP.Enabled {
			vKey, _ := s.vaultKeyBytes()
			bindPass, _ := security.DecryptSecret(vKey, authCfg.LDAP.BindPasswordEnc)
			if extID, lErr := security.AuthenticateLDAP(authCfg.LDAP, bindPass, req.Username, req.Password); lErr == nil {
				if synced, upErr := s.opts.Store.UpsertExternalUser(extID.Username, extID.DisplayName, extID.Role, "ldap"); upErr == nil {
					u = synced
					authSource = "ldap"
				}
			}
		}
	}

	if u == nil {
		s.loginGuard.RecordFailure(guardKey)
		s.opts.Store.RecordOpLog(0, req.Username, "", "LOGIN_FAILED", "auth", "用户名或密码错误", ip, "failed")
		c.JSON(http.StatusUnauthorized, gin.H{"error": "用户名或密码错误"})
		return
	}
	if !u.Enabled {
		s.opts.Store.RecordOpLog(u.ID, u.Username, u.Role, "LOGIN_FAILED", "auth", "账号已禁用", ip, "failed")
		c.JSON(http.StatusForbidden, gin.H{"error": "账号已被管理员禁用"})
		return
	}
	s.loginGuard.Reset(guardKey)

	// 若用户已启用 TOTP MFA，强制进行双因子校验
	if u.MFAEnabled {
		if strings.TrimSpace(req.TOTPCode) != "" {
			if !s.verifyUserMFACode(u, req.TOTPCode) {
				s.loginGuard.RecordFailure("mfa:" + guardKey)
				s.opts.Store.RecordOpLog(u.ID, u.Username, u.Role, "MFA_FAILED", "auth", "登录附带双因子验证码无效", ip, "failed")
				c.JSON(http.StatusUnauthorized, gin.H{"error": "双因子验证码无效或已使用"})
				return
			}
		} else {
			mfaTok, err := s.signMFAPreAuthToken(u)
			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"error": "签发 MFA 验证令牌失败"})
				return
			}
			c.JSON(http.StatusOK, gin.H{
				"mfa_required": true,
				"mfa_token":    mfaTok,
				"username":     u.Username,
			})
			return
		}
	}

	token, err := s.signToken(u)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "签发令牌失败"})
		return
	}

	s.opts.Store.RecordLogin(u.ID, ip)
	s.opts.Store.RecordOpLog(u.ID, u.Username, u.Role, "LOGIN", "auth", "登录管理后台 ("+authSource+")", ip, "success")
	authCfg := s.opts.Store.GetAuthSecuritySettings()

	c.JSON(http.StatusOK, gin.H{
		"token":              token,
		"user":               u,
		"engine":             s.engineStatus(),
		"mfa_setup_required": authCfg.RequireMFAAll && !u.MFAEnabled,
	})
}

func (s *Server) handleMe(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{
		"user":   currentUser(c),
		"engine": s.engineStatus(),
	})
}

func (s *Server) handleLogout(c *gin.Context) {
	u := currentUser(c)
	if u != nil {
		s.opts.Store.RecordOpLog(u.ID, u.Username, u.Role, "LOGOUT", "auth", "退出管理后台", c.ClientIP(), "success")
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) handleChangePassword(c *gin.Context) {
	var req struct {
		OldPassword string `json:"old_password" binding:"required"`
		NewPassword string `json:"new_password" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请填写原密码与新密码"})
		return
	}
	if len(req.NewPassword) < 6 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "新密码长度不能少于 6 位"})
		return
	}
	u := currentUser(c)
	if !store.VerifyPassword(u.PasswordHash, req.OldPassword) {
		s.opts.Store.RecordOpLog(u.ID, u.Username, u.Role, "CHANGE_PASSWORD", "user:"+u.Username, "原密码校验失败", c.ClientIP(), "failed")
		c.JSON(http.StatusBadRequest, gin.H{"error": "原密码不正确"})
		return
	}
	if _, err := s.opts.Store.UpdateUser(u.ID, nil, nil, nil, &req.NewPassword); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	s.opts.Store.RecordOpLog(u.ID, u.Username, u.Role, "CHANGE_PASSWORD", "user:"+u.Username, "用户自助修改密码", c.ClientIP(), "success")
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// ==================== 安全总览 ====================

func (s *Server) handleDashboardStats(c *gin.Context) {
	stats, err := s.opts.Store.GetDashboardStats()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"stats":  stats,
		"engine": s.engineStatus(),
	})
}

// ==================== 终端录像查询与回放 ====================

func (s *Server) handleListSessions(c *gin.Context) {
	q := store.SessionQuery{
		Q:         c.Query("q"),
		AgentID:   c.Query("agent_id"),
		Hostname:  c.Query("hostname"),
		TTYName:   c.Query("tty"),
		Username:  c.Query("username"),
		Status:    c.Query("status"),
		HasAlerts: c.Query("has_alerts") == "true" || c.Query("has_alerts") == "1",
		Page:      parseIntQuery(c, "page", 1),
		PageSize:  parseIntQuery(c, "page_size", 20),
	}
	if v := c.Query("login_uid"); v != "" {
		if uid, err := strconv.ParseUint(v, 10, 32); err == nil {
			u32 := uint32(uid)
			q.LoginUID = &u32
		}
	}
	q.From = parseTimeQuery(c, "from")
	q.To = parseTimeQuery(c, "to")

	items, total, err := s.opts.Store.ListSessions(q)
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

func (s *Server) handleGetSession(c *gin.Context) {
	id, err := parseUintParam(c, "id")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid session id"})
		return
	}
	sess, err := s.opts.Store.GetSession(id)
	if errors.Is(err, store.ErrNotFound) {
		c.JSON(http.StatusNotFound, gin.H{"error": "录像会话不存在"})
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	events, _ := s.opts.Store.ListEventsBySession(sess.ID, sess.SessionUID, sess.SessionKey)
	c.JSON(http.StatusOK, gin.H{
		"session": sess,
		"events":  events,
	})
}

func (s *Server) sessionRecordingCandidates(sess *store.TTYSession) []string {
	if sess.Status == store.SessionStatusActive && s.opts.FlushSession != nil {
		s.opts.FlushSession(sess.SessionKey)
	}
	candidates := []string{sess.FilePath}
	if sess.FilePath != "" && !strings.HasSuffix(sess.FilePath, ".tmp") {
		candidates = append(candidates, sess.FilePath+".tmp")
	}
	if s.opts.RecordsDir != "" && sess.FileName != "" {
		base := filepath.Base(sess.FileName)
		candidates = append(candidates,
			filepath.Join(s.opts.RecordsDir, base),
			filepath.Join(s.opts.RecordsDir, base+".tmp"),
		)
	}
	return candidates
}

func (s *Server) resolveRecordingFile(sess *store.TTYSession) (string, error) {
	for _, p := range s.sessionRecordingCandidates(sess) {
		if p == "" {
			continue
		}
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p, nil
		}
	}
	return "", os.ErrNotExist
}

func (s *Server) handleGetSessionCast(c *gin.Context) {
	id, err := parseUintParam(c, "id")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid session id"})
		return
	}
	sess, err := s.opts.Store.GetSession(id)
	if errors.Is(err, store.ErrNotFound) {
		c.JSON(http.StatusNotFound, gin.H{"error": "录像会话不存在"})
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	rc, src, size, err := s.storageMgr.OpenStream(c.Request.Context(), s.sessionRecordingCandidates(sess), sess.StorageBackend, sess.StorageKey)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "录像文件不存在或已被清理"})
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

	// 在线回放：解压 .cast.gz 返回纯 asciinema v2 文本流（支持本地热盘或 S3/MinIO 对象存储透明拉取）
	gz, err := gzip.NewReader(rc)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "录像文件 gzip 格式损坏"})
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

var ansiStripRe = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07]*\x07|\r`)

type TranscriptLine struct {
	Time float64 `json:"time"`
	Text string  `json:"text"`
}

func (s *Server) handleGetSessionTranscript(c *gin.Context) {
	id, err := parseUintParam(c, "id")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid session id"})
		return
	}
	sess, err := s.opts.Store.GetSession(id)
	if errors.Is(err, store.ErrNotFound) {
		c.JSON(http.StatusNotFound, gin.H{"error": "录像会话不存在"})
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	rc, _, _, err := s.storageMgr.OpenStream(c.Request.Context(), s.sessionRecordingCandidates(sess), sess.StorageBackend, sess.StorageKey)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "录像文件不存在"})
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

func (s *Server) handleDeleteSession(c *gin.Context) {
	id, err := parseUintParam(c, "id")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid session id"})
		return
	}
	sess, err := s.opts.Store.DeleteSession(id)
	if errors.Is(err, store.ErrNotFound) {
		c.JSON(http.StatusNotFound, gin.H{"error": "录像会话不存在"})
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	_ = s.storageMgr.Delete(c.Request.Context(), s.sessionRecordingCandidates(sess), sess.StorageBackend, sess.StorageKey)

	u := currentUser(c)
	s.opts.Store.RecordOpLog(u.ID, u.Username, u.Role, "SESSION_DELETE", "session:"+sess.FileName,
		fmt.Sprintf("删除录像会话 id=%d file=%s", sess.ID, sess.FileName), c.ClientIP(), "success")
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) handleResyncSessions(c *gin.Context) {
	added, updated, err := s.opts.Store.SyncRecordingsFromDisk(s.opts.RecordsDir)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if added > 0 || updated > 0 {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			s.indexer.Backfill(ctx, false, 300)
		}()
	}
	u := currentUser(c)
	s.opts.Store.RecordOpLog(u.ID, u.Username, u.Role, "SESSION_RESYNC", s.opts.RecordsDir,
		fmt.Sprintf("扫描同步录像目录: 新增=%d 更新=%d", added, updated), c.ClientIP(), "success")
	c.JSON(http.StatusOK, gin.H{"added": added, "updated": updated})
}

// ==================== 审计事件查询、处置与导出 ====================

func (s *Server) parseEventQuery(c *gin.Context) store.EventQuery {
	q := store.EventQuery{
		Q:         c.Query("q"),
		AgentID:   c.Query("agent_id"),
		Hostname:  c.Query("hostname"),
		EventType: c.Query("event_type"),
		Severity:  c.Query("severity"),
		Source:    c.Query("source"),
		RuleID:    c.Query("rule_id"),
		Binary:    c.Query("binary"),
		TTYName:   c.Query("tty"),
		Username:  c.Query("username"),
		Status:    c.Query("status"),
		Page:      parseIntQuery(c, "page", 1),
		PageSize:  parseIntQuery(c, "page_size", 20),
	}
	if v := c.Query("login_uid"); v != "" {
		if uid, err := strconv.ParseUint(v, 10, 32); err == nil {
			u32 := uint32(uid)
			q.LoginUID = &u32
		}
	}
	if v := c.Query("session_id"); v != "" {
		if sid, err := strconv.ParseUint(v, 10, 64); err == nil {
			su := uint(sid)
			q.SessionID = &su
		}
	}
	q.From = parseTimeQuery(c, "from")
	q.To = parseTimeQuery(c, "to")
	return q
}

func (s *Server) handleListEvents(c *gin.Context) {
	q := s.parseEventQuery(c)
	items, total, err := s.opts.Store.ListAuditEvents(q)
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

func (s *Server) handleExportEvents(c *gin.Context) {
	q := s.parseEventQuery(c)
	items, err := s.opts.Store.ExportAuditEvents(q, 5000)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	u := currentUser(c)
	format := strings.ToLower(strings.TrimSpace(c.DefaultQuery("format", "csv")))
	s.opts.Store.RecordOpLog(u.ID, u.Username, u.Role, "EVENT_EXPORT", "events",
		fmt.Sprintf("导出审计日志 format=%s count=%d", format, len(items)), c.ClientIP(), "success")

	ts := time.Now().Format("20060102_150405")
	if format == "json" {
		c.Header("Content-Disposition", fmt.Sprintf(`attachment; filename="audit_events_%s.json"`, ts))
		c.JSON(http.StatusOK, items)
		return
	}

	var buf bytes.Buffer
	buf.WriteString("\xEF\xBB\xBF") // UTF-8 BOM 方便 Excel 直接打开中文
	w := csv.NewWriter(&buf)
	_ = w.Write([]string{"ID", "主机", "AgentID", "时间", "类型", "来源", "规则ID", "级别", "动作", "用户", "LoginUID", "PID", "终端", "命令", "目标路径", "状态", "处置人", "备注"})
	for _, ev := range items {
		_ = w.Write([]string{
			strconv.FormatUint(uint64(ev.ID), 10),
			ev.Hostname,
			ev.AgentID,
			ev.OccurredAt.Format("2006-01-02 15:04:05"),
			ev.EventType,
			ev.Source,
			ev.RuleID,
			ev.Severity,
			ev.Action,
			ev.Username,
			strconv.FormatUint(uint64(ev.LoginUID), 10),
			strconv.FormatUint(uint64(ev.Pid), 10),
			ev.TTYName,
			ev.Binary,
			ev.Target,
			ev.Status,
			ev.HandledBy,
			ev.Note,
		})
	}
	w.Flush()
	c.Header("Content-Disposition", fmt.Sprintf(`attachment; filename="audit_events_%s.csv"`, ts))
	c.Data(http.StatusOK, "text/csv; charset=utf-8", buf.Bytes())
}

func (s *Server) handleUpdateEventStatus(c *gin.Context) {
	id, err := parseUintParam(c, "id")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid event id"})
		return
	}
	var req struct {
		Status string `json:"status" binding:"required"`
		Note   string `json:"note"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "参数无效"})
		return
	}
	u := currentUser(c)
	ev, err := s.opts.Store.UpdateAuditEventStatus(id, req.Status, req.Note, u.Username)
	if errors.Is(err, store.ErrNotFound) {
		c.JSON(http.StatusNotFound, gin.H{"error": "审计事件不存在"})
		return
	}
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	s.opts.Store.RecordOpLog(u.ID, u.Username, u.Role, "EVENT_HANDLE", fmt.Sprintf("event:%d", ev.ID),
		fmt.Sprintf("处置事件 rule=%s status=%s note=%s", ev.RuleID, ev.Status, ev.Note), c.ClientIP(), "success")
	c.JSON(http.StatusOK, gin.H{"event": ev})
}

// ==================== 规则配置查看与热更新 ====================

func (s *Server) handleGetRules(c *gin.Context) {
	s.rulesMu.Lock()
	rawBytes, err := os.ReadFile(s.opts.RulesPath)
	s.rulesMu.Unlock()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "读取规则文件失败: " + err.Error()})
		return
	}
	cfg, err := rules.ParseConfigYAML(rawBytes)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "解析规则文件失败: " + err.Error()})
		return
	}
	cmdRules, targetRules, w1 := rules.CompileRules(cfg)
	vfsRules, exempts, w2 := rules.CompileVFSRules(cfg)
	execExempts, w3 := rules.CompileExecExemptions(cfg)
	warnings := append(append(w1, w2...), w3...)

	c.JSON(http.StatusOK, gin.H{
		"rules_path":     s.opts.RulesPath,
		"policy_version": s.opts.Store.LatestPolicyVersionNumber(),
		"raw_yaml":       string(rawBytes),
		"config":         cfg,
		"summary": gin.H{
			"cmd_slots":              len(cmdRules),
			"max_cmd_slots":          rules.MaxCmdRules,
			"target_slots":           len(targetRules),
			"max_target_slots":       rules.MaxTargetRules,
			"exec_exempt_slots":      len(execExempts),
			"max_exec_exempt_slots":  rules.MaxExecExemptions,
			"vfs_slots":              len(vfsRules),
			"max_vfs_slots":          rules.MaxVFSRules,
			"exempt_slots":           len(exempts),
			"max_exempt_slots":       rules.MaxExemptComms,
			"compile_warnings":       warnings,
		},
		"engine": s.engineStatus(),
	})
}

func (s *Server) handleUpdateRules(c *gin.Context) {
	var req struct {
		RawYAML string            `json:"raw_yaml"`
		Config  *rules.RuleConfig `json:"config"`
		Comment string            `json:"comment"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "无效的请求体"})
		return
	}

	var (
		rawBytes []byte
		cfg      *rules.RuleConfig
		err      error
	)
	if strings.TrimSpace(req.RawYAML) != "" {
		rawBytes = []byte(req.RawYAML)
		cfg, err = rules.ParseConfigYAML(rawBytes)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "YAML 语法错误: " + err.Error()})
			return
		}
	} else if req.Config != nil {
		cfg = req.Config
		rawBytes, err = rules.MarshalConfigYAML(cfg)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "YAML 序列化失败: " + err.Error()})
			return
		}
	} else {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请提供 raw_yaml 或 config"})
		return
	}

	cmdRules, targetRules, w1 := rules.CompileRules(cfg)
	vfsRules, exempts, w2 := rules.CompileVFSRules(cfg)
	execExempts, w3 := rules.CompileExecExemptions(cfg)
	warnings := append(append(w1, w2...), w3...)

	s.rulesMu.Lock()
	tmpPath := s.opts.RulesPath + ".tmp"
	if err := os.WriteFile(tmpPath, rawBytes, 0640); err != nil {
		s.rulesMu.Unlock()
		c.JSON(http.StatusInternalServerError, gin.H{"error": "写入临时规则文件失败: " + err.Error()})
		return
	}
	if err := os.Rename(tmpPath, s.opts.RulesPath); err != nil {
		_ = os.Remove(tmpPath)
		s.rulesMu.Unlock()
		c.JSON(http.StatusInternalServerError, gin.H{"error": "替换规则文件失败: " + err.Error()})
		return
	}
	s.rulesMu.Unlock()

	u := currentUser(c)
	comment := strings.TrimSpace(req.Comment)
	if comment == "" {
		comment = "通过管理后台更新策略"
	}
	pv, pvErr := s.opts.Store.CreatePolicyVersion(string(rawBytes), comment, u.Username)
	var policyVer int64
	if pvErr == nil && pv != nil {
		policyVer = pv.Version
	}

	reloadedInKernel := false
	if s.opts.ReloadFunc != nil {
		if err := s.opts.ReloadFunc(cfg); err != nil {
			s.opts.Store.RecordOpLog(u.ID, u.Username, u.Role, "RULE_UPDATE", s.opts.RulesPath,
				"文件已保存但内核热更新失败: "+err.Error(), c.ClientIP(), "failed")
			c.JSON(http.StatusInternalServerError, gin.H{"error": "规则文件已保存，但内核热更新失败: " + err.Error()})
			return
		}
		reloadedInKernel = true
	}

	s.opts.Store.RecordOpLog(u.ID, u.Username, u.Role, "RULE_UPDATE", s.opts.RulesPath,
		fmt.Sprintf("发布策略 v%d (cmd=%d target=%d exec_exempt=%d vfs=%d exempt=%d local_reloaded=%v)",
			policyVer, len(cmdRules), len(targetRules), len(execExempts), len(vfsRules), len(exempts), reloadedInKernel),
		c.ClientIP(), "success")

	c.JSON(http.StatusOK, gin.H{
		"ok":                 true,
		"policy_version":     policyVer,
		"reloaded_in_kernel": reloadedInKernel,
		"warnings":           warnings,
		"summary": gin.H{
			"cmd_slots":         len(cmdRules),
			"target_slots":      len(targetRules),
			"exec_exempt_slots": len(execExempts),
			"vfs_slots":         len(vfsRules),
			"exempt_slots":      len(exempts),
		},
	})
}

func (s *Server) handleReloadRules(c *gin.Context) {
	cfg, err := rules.LoadConfig(s.opts.RulesPath)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "加载规则失败: " + err.Error()})
		return
	}
	reloaded := false
	if s.opts.ReloadFunc != nil {
		if err := s.opts.ReloadFunc(cfg); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "内核热更新失败: " + err.Error()})
			return
		}
		reloaded = true
	}
	u := currentUser(c)
	s.opts.Store.RecordOpLog(u.ID, u.Username, u.Role, "RULE_RELOAD", s.opts.RulesPath,
		fmt.Sprintf("手动触发规则重载 kernel_reloaded=%v", reloaded), c.ClientIP(), "success")
	c.JSON(http.StatusOK, gin.H{"ok": true, "reloaded_in_kernel": reloaded})
}

// ==================== 用户管理（仅管理员） ====================

func (s *Server) handleListUsers(c *gin.Context) {
	users, err := s.opts.Store.ListUsers()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": users})
}

func (s *Server) handleCreateUser(c *gin.Context) {
	var req struct {
		Username    string `json:"username" binding:"required"`
		DisplayName string `json:"display_name"`
		Password    string `json:"password" binding:"required"`
		Role        string `json:"role" binding:"required"`
		Enabled     *bool  `json:"enabled"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请完整填写用户名、密码与角色"})
		return
	}
	if len(req.Password) < 6 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "密码长度不能少于 6 位"})
		return
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}

	created, err := s.opts.Store.CreateUser(req.Username, req.DisplayName, req.Password, req.Role, enabled)
	if errors.Is(err, store.ErrDuplicateUsername) {
		c.JSON(http.StatusConflict, gin.H{"error": "用户名已存在"})
		return
	}
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	actor := currentUser(c)
	s.opts.Store.RecordOpLog(actor.ID, actor.Username, actor.Role, "USER_CREATE", "user:"+created.Username,
		fmt.Sprintf("创建账号 username=%s role=%s enabled=%v", created.Username, created.Role, created.Enabled),
		c.ClientIP(), "success")
	c.JSON(http.StatusCreated, gin.H{"user": created})
}

func (s *Server) handleUpdateUser(c *gin.Context) {
	id, err := parseUintParam(c, "id")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid user id"})
		return
	}
	var req struct {
		DisplayName *string `json:"display_name"`
		Role        *string `json:"role"`
		Enabled     *bool   `json:"enabled"`
		Password    *string `json:"password"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "参数格式错误"})
		return
	}
	if req.Password != nil && *req.Password != "" && len(*req.Password) < 6 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "重置密码长度不能少于 6 位"})
		return
	}

	updated, err := s.opts.Store.UpdateUser(id, req.DisplayName, req.Role, req.Enabled, req.Password)
	if errors.Is(err, store.ErrNotFound) {
		c.JSON(http.StatusNotFound, gin.H{"error": "用户不存在"})
		return
	}
	if errors.Is(err, store.ErrLastAdmin) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "系统至少需要保留一名启用状态的管理员"})
		return
	}
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	actor := currentUser(c)
	s.opts.Store.RecordOpLog(actor.ID, actor.Username, actor.Role, "USER_UPDATE", "user:"+updated.Username,
		fmt.Sprintf("修改账号 role=%s enabled=%v reset_pwd=%v", updated.Role, updated.Enabled, req.Password != nil && *req.Password != ""),
		c.ClientIP(), "success")
	c.JSON(http.StatusOK, gin.H{"user": updated})
}

func (s *Server) handleDeleteUser(c *gin.Context) {
	id, err := parseUintParam(c, "id")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid user id"})
		return
	}
	actor := currentUser(c)
	if actor.ID == id {
		c.JSON(http.StatusBadRequest, gin.H{"error": "不能删除当前登录的账号"})
		return
	}
	target, err := s.opts.Store.GetUserByID(id)
	if errors.Is(err, store.ErrNotFound) {
		c.JSON(http.StatusNotFound, gin.H{"error": "用户不存在"})
		return
	}
	if err := s.opts.Store.DeleteUser(id); err != nil {
		if errors.Is(err, store.ErrLastAdmin) {
			c.JSON(http.StatusBadRequest, gin.H{"error": "不能删除最后一名活跃管理员"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	s.opts.Store.RecordOpLog(actor.ID, actor.Username, actor.Role, "USER_DELETE", "user:"+target.Username,
		fmt.Sprintf("删除账号 id=%d username=%s role=%s", target.ID, target.Username, target.Role),
		c.ClientIP(), "success")
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// ==================== 后台操作日志 ====================

func (s *Server) handleListOpLogs(c *gin.Context) {
	u := currentUser(c)
	q := store.OpLogQuery{
		Q:        c.Query("q"),
		Username: c.Query("username"),
		Action:   c.Query("action"),
		Status:   c.Query("status"),
		Page:     parseIntQuery(c, "page", 1),
		PageSize: parseIntQuery(c, "page_size", 20),
	}
	q.From = parseTimeQuery(c, "from")
	q.To = parseTimeQuery(c, "to")

	// 普通查看用户仅可查看自身操作日志，管理员可查看全局操作日志
	if u.Role != store.RoleAdmin {
		q.Username = u.Username
	}

	items, total, err := s.opts.Store.ListOpLogs(q)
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

// ==================== 参数解析工具 ====================

func parseIntQuery(c *gin.Context, key string, def int) int {
	raw := c.Query(key)
	if raw == "" {
		return def
	}
	v, err := strconv.Atoi(raw)
	if err != nil || v <= 0 {
		return def
	}
	return v
}

func parseUintParam(c *gin.Context, key string) (uint, error) {
	v, err := strconv.ParseUint(c.Param(key), 10, 64)
	return uint(v), err
}

func parseTimeQuery(c *gin.Context, key string) *time.Time {
	raw := strings.TrimSpace(c.Query(key))
	if raw == "" {
		return nil
	}
	layouts := []string{
		time.RFC3339,
		"2006-01-02T15:04:05",
		"2006-01-02 15:04:05",
		"2006-01-02",
	}
	for _, layout := range layouts {
		if t, err := time.ParseInLocation(layout, raw, time.Local); err == nil {
			if layout == "2006-01-02" && key == "to" {
				t = t.Add(24*time.Hour - time.Second)
			}
			return &t
		}
	}
	return nil
}
