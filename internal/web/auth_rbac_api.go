package web

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"op-audit/internal/security"
	"op-audit/internal/store"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
)

type pendingMFASetup struct {
	Secret    string
	ExpiresAt time.Time
}

type oidcStateEntry struct {
	Nonce       string
	RedirectURL string
	ExpiresAt   time.Time
}

type ssoExchangeEntry struct {
	UserID    uint
	ExpiresAt time.Time
}

type phase2AuthState struct {
	mu         sync.Mutex
	mfaPending map[uint]pendingMFASetup
	oidcStates map[string]oidcStateEntry
	ssoCodes   map[string]ssoExchangeEntry
}

func newPhase2AuthState() *phase2AuthState {
	return &phase2AuthState{
		mfaPending: make(map[uint]pendingMFASetup),
		oidcStates: make(map[string]oidcStateEntry),
		ssoCodes:   make(map[string]ssoExchangeEntry),
	}
}

func (s *Server) registerPhase2Routes(api, authed, admin *gin.RouterGroup) {
	// 公开认证扩展接口（提供商发现、MFA 二次验证、OIDC 回调与单次换取）
	api.GET("/auth/providers", s.handleAuthProviders)
	api.POST("/auth/mfa/verify", s.handleVerifyMFALogin)
	api.GET("/auth/oidc/login", s.handleOIDCLogin)
	api.GET("/auth/oidc/callback", s.handleOIDCCallback)
	api.POST("/auth/sso/exchange", s.handleSSOExchange)

	// 已登录用户自助：个人 MFA 绑定/解绑 & 个人 SSH 公钥管理
	authed.POST("/profile/mfa/setup", s.handleMFASetup)
	authed.POST("/profile/mfa/enable", s.handleMFAEnable)
	authed.POST("/profile/mfa/disable", s.handleMFADisable)

	authed.GET("/profile/ssh-keys", s.handleListUserSSHKeys)
	authed.POST("/profile/ssh-keys", s.handleCreateUserSSHKey)
	authed.DELETE("/profile/ssh-keys/:id", s.handleDeleteUserSSHKey)

	// 管理员：MFA/LDAP/OIDC 全局认证配置、用户 MFA 重置、用户组与细粒度资产授权规则
	admin.GET("/auth/security-settings", s.handleGetAuthSecuritySettings)
	admin.PUT("/auth/security-settings", s.handleUpdateAuthSecuritySettings)
	admin.POST("/auth/sso/ldap/test", s.handleTestLDAP)
	admin.POST("/users/:id/mfa/reset", s.handleAdminResetUserMFA)

	admin.GET("/rbac/groups", s.handleListUserGroups)
	admin.POST("/rbac/groups", s.handleCreateUserGroup)
	admin.PUT("/rbac/groups/:id", s.handleUpdateUserGroup)
	admin.DELETE("/rbac/groups/:id", s.handleDeleteUserGroup)

	admin.GET("/rbac/policies", s.handleListAccessPolicies)
	admin.POST("/rbac/policies", s.handleCreateAccessPolicy)
	admin.PUT("/rbac/policies/:id", s.handleUpdateAccessPolicy)
	admin.DELETE("/rbac/policies/:id", s.handleDeleteAccessPolicy)
}

func (s *Server) signMFAPreAuthToken(u *store.User) (string, error) {
	now := time.Now()
	claims := authClaims{
		UserID:   u.ID,
		Username: u.Username,
		Role:     u.Role,
		Scope:    "mfa",
		RegisteredClaims: jwt.RegisteredClaims{
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(5 * time.Minute)),
			Subject:   fmt.Sprintf("mfa:%d", u.ID),
		},
	}
	return jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(s.jwtSecret)
}

func (s *Server) vaultKeyBytes() ([]byte, error) {
	return s.opts.Store.GetOrCreateSSHVaultKey()
}

func (s *Server) verifyUserMFACode(u *store.User, code string) bool {
	code = strings.TrimSpace(code)
	if !u.MFAEnabled || code == "" {
		return false
	}
	vKey, err := s.vaultKeyBytes()
	if err == nil && u.MFASecretEnc != "" {
		if secret, decErr := security.DecryptSecret(vKey, u.MFASecretEnc); decErr == nil && secret != "" {
			if ok, step := security.VerifyTOTP(secret, code, time.Now(), u.LastTOTPStep); ok {
				_ = s.opts.Store.UpdateUserLastTOTPStep(u.ID, step)
				return true
			}
		}
	}
	if ok, nextJSON := security.ConsumeRecoveryCode(code, u.MFARecoveryHashes); ok {
		_ = s.opts.Store.UpdateUserRecoveryHashes(u.ID, nextJSON)
		return true
	}
	return false
}

// ==================== 1. 公开认证扩展接口 ====================

func (s *Server) handleAuthProviders(c *gin.Context) {
	cfg := s.opts.Store.GetAuthSecuritySettings()
	c.JSON(http.StatusOK, gin.H{
		"ldap_enabled":    cfg.LDAP.Enabled,
		"oidc_enabled":    cfg.OIDC.Enabled,
		"oidc_name":       cfg.OIDC.ProviderName,
		"require_mfa_all": cfg.RequireMFAAll,
	})
}

func (s *Server) handleVerifyMFALogin(c *gin.Context) {
	var req struct {
		MFAToken string `json:"mfa_token" binding:"required"`
		Code     string `json:"code" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请输入双因子验证码"})
		return
	}
	var claims authClaims
	tok, err := jwt.ParseWithClaims(req.MFAToken, &claims, func(token *jwt.Token) (any, error) {
		if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method")
		}
		return s.jwtSecret, nil
	})
	if err != nil || !tok.Valid || claims.Scope != "mfa" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "双因子验证会话已过期，请重新登录"})
		return
	}

	guardKey := fmt.Sprintf("mfa:%d:%s", claims.UserID, c.ClientIP())
	if lErr := s.loginGuard.Check(guardKey); lErr != nil {
		c.JSON(http.StatusTooManyRequests, gin.H{"error": lErr.Error()})
		return
	}

	u, err := s.opts.Store.GetUserByID(claims.UserID)
	if err != nil || !u.Enabled {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "账号不存在或已禁用"})
		return
	}
	if !s.verifyUserMFACode(u, req.Code) {
		s.loginGuard.RecordFailure(guardKey)
		s.opts.Store.RecordOpLog(u.ID, u.Username, u.Role, "MFA_FAILED", "auth", "双因子验证码校验失败", c.ClientIP(), "failed")
		c.JSON(http.StatusUnauthorized, gin.H{"error": "双因子验证码无效或已被使用"})
		return
	}
	s.loginGuard.Reset(guardKey)

	jwtTok, err := s.signToken(u)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "签发令牌失败"})
		return
	}
	s.opts.Store.RecordLogin(u.ID, c.ClientIP())
	s.opts.Store.RecordOpLog(u.ID, u.Username, u.Role, "LOGIN_MFA", "auth", "双因子认证登录成功", c.ClientIP(), "success")
	c.JSON(http.StatusOK, gin.H{
		"token":  jwtTok,
		"user":   u,
		"engine": s.engineStatus(),
	})
}

func (s *Server) handleOIDCLogin(c *gin.Context) {
	cfg := s.opts.Store.GetAuthSecuritySettings()
	if !cfg.OIDC.Enabled {
		c.JSON(http.StatusBadRequest, gin.H{"error": "尚未启用 OIDC / OAuth2 单点登录"})
		return
	}
	ep, err := security.ResolveOIDCEndpoints(c.Request.Context(), cfg.OIDC)
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}
	redirectURL := strings.TrimSpace(cfg.OIDC.RedirectURL)
	if redirectURL == "" {
		scheme := "http"
		if c.Request.TLS != nil || strings.EqualFold(c.GetHeader("X-Forwarded-Proto"), "https") {
			scheme = "https"
		}
		redirectURL = fmt.Sprintf("%s://%s/api/v1/auth/oidc/callback", scheme, c.Request.Host)
	}
	state, _ := store.RandomHex(16)
	nonce, _ := store.RandomHex(16)
	authURL, err := security.BuildOIDCAuthURL(ep, cfg.OIDC, redirectURL, state, nonce)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	s.authState.mu.Lock()
	now := time.Now()
	for k, v := range s.authState.oidcStates {
		if now.After(v.ExpiresAt) {
			delete(s.authState.oidcStates, k)
		}
	}
	s.authState.oidcStates[state] = oidcStateEntry{
		Nonce:       nonce,
		RedirectURL: redirectURL,
		ExpiresAt:   now.Add(5 * time.Minute),
	}
	s.authState.mu.Unlock()

	if c.Query("mode") == "json" {
		c.JSON(http.StatusOK, gin.H{"auth_url": authURL, "state": state})
		return
	}
	c.Redirect(http.StatusFound, authURL)
}

func (s *Server) handleOIDCCallback(c *gin.Context) {
	state := strings.TrimSpace(c.Query("state"))
	code := strings.TrimSpace(c.Query("code"))
	if state == "" || code == "" {
		c.Redirect(http.StatusFound, "/login?sso_error="+url.QueryEscape("OIDC 回调缺少 state 或 code 参数"))
		return
	}

	s.authState.mu.Lock()
	entry, ok := s.authState.oidcStates[state]
	delete(s.authState.oidcStates, state) // 单次消费防重放与 CSRF
	s.authState.mu.Unlock()
	if !ok || time.Now().After(entry.ExpiresAt) {
		c.Redirect(http.StatusFound, "/login?sso_error="+url.QueryEscape("OIDC 状态校验失败或已过期，请重试"))
		return
	}

	cfg := s.opts.Store.GetAuthSecuritySettings()
	if !cfg.OIDC.Enabled {
		c.Redirect(http.StatusFound, "/login?sso_error="+url.QueryEscape("OIDC 未启用"))
		return
	}
	ep, err := security.ResolveOIDCEndpoints(c.Request.Context(), cfg.OIDC)
	if err != nil {
		c.Redirect(http.StatusFound, "/login?sso_error="+url.QueryEscape(err.Error()))
		return
	}
	vKey, _ := s.vaultKeyBytes()
	clientSecret, _ := security.DecryptSecret(vKey, cfg.OIDC.ClientSecretEnc)
	extID, err := security.ExchangeOIDCCode(c.Request.Context(), ep, cfg.OIDC, clientSecret, entry.RedirectURL, code)
	if err != nil {
		s.opts.Store.RecordOpLog(0, "oidc", "", "OIDC_LOGIN_FAILED", "auth", err.Error(), c.ClientIP(), "failed")
		c.Redirect(http.StatusFound, "/login?sso_error="+url.QueryEscape(err.Error()))
		return
	}
	u, err := s.opts.Store.UpsertExternalUser(extID.Username, extID.DisplayName, extID.Role, "oidc")
	if err != nil {
		c.Redirect(http.StatusFound, "/login?sso_error="+url.QueryEscape(err.Error()))
		return
	}
	if cfg.OIDC.SyncGroups && len(extID.Groups) > 0 {
		_ = s.opts.Store.SyncUserGroupsByNames(u.ID, extID.Groups)
	}

	// 签发 60 秒一次性交换码，避免在浏览器 URL / Referer 中暴露长期 JWT
	ssoCode, _ := store.RandomHex(20)
	s.authState.mu.Lock()
	s.authState.ssoCodes[ssoCode] = ssoExchangeEntry{
		UserID:    u.ID,
		ExpiresAt: time.Now().Add(60 * time.Second),
	}
	s.authState.mu.Unlock()

	c.Redirect(http.StatusFound, "/login?sso_code="+url.QueryEscape(ssoCode))
}

func (s *Server) handleSSOExchange(c *gin.Context) {
	var req struct {
		Code string `json:"code" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "缺少 SSO 交换码"})
		return
	}
	s.authState.mu.Lock()
	entry, ok := s.authState.ssoCodes[req.Code]
	delete(s.authState.ssoCodes, req.Code) // 一次性消费
	s.authState.mu.Unlock()
	if !ok || time.Now().After(entry.ExpiresAt) {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "SSO 一次性交换码无效或已过期"})
		return
	}
	u, err := s.opts.Store.GetUserByID(entry.UserID)
	if err != nil || !u.Enabled {
		c.JSON(http.StatusForbidden, gin.H{"error": "账号不可用"})
		return
	}
	if u.MFAEnabled {
		mfaTok, err := s.signMFAPreAuthToken(u)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "签发 MFA 令牌失败"})
			return
		}
		c.JSON(http.StatusOK, gin.H{
			"mfa_required": true,
			"mfa_token":    mfaTok,
			"username":     u.Username,
		})
		return
	}
	jwtTok, err := s.signToken(u)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "签发令牌失败"})
		return
	}
	s.opts.Store.RecordLogin(u.ID, c.ClientIP())
	s.opts.Store.RecordOpLog(u.ID, u.Username, u.Role, "OIDC_LOGIN", "auth", "OIDC 单点登录成功", c.ClientIP(), "success")
	authCfg := s.opts.Store.GetAuthSecuritySettings()
	c.JSON(http.StatusOK, gin.H{
		"token":              jwtTok,
		"user":               u,
		"engine":             s.engineStatus(),
		"mfa_setup_required": authCfg.RequireMFAAll && !u.MFAEnabled,
	})
}

// ==================== 2. 个人 MFA 绑定/解绑 ====================

func (s *Server) handleMFASetup(c *gin.Context) {
	u := currentUser(c)
	secret, err := security.GenerateTOTPSecret()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "生成 MFA 密钥失败"})
		return
	}
	uri := security.BuildOTPAuthURI("OpAudit", u.Username, secret)
	qrDataURL, err := security.BuildQRCodeDataURL(uri)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "生成二维码失败"})
		return
	}

	s.authState.mu.Lock()
	s.authState.mfaPending[u.ID] = pendingMFASetup{
		Secret:    secret,
		ExpiresAt: time.Now().Add(10 * time.Minute),
	}
	s.authState.mu.Unlock()

	c.JSON(http.StatusOK, gin.H{
		"secret":      secret,
		"otpauth_uri": uri,
		"qr_data_url": qrDataURL,
	})
}

func (s *Server) handleMFAEnable(c *gin.Context) {
	u := currentUser(c)
	var req struct {
		Code string `json:"code" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请输入 Authenticator 中的 6 位动态验证码"})
		return
	}

	s.authState.mu.Lock()
	pending, ok := s.authState.mfaPending[u.ID]
	s.authState.mu.Unlock()
	if !ok || time.Now().After(pending.ExpiresAt) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "MFA 初始化会话已过期，请重新生成二维码"})
		return
	}
	okCode, step := security.VerifyTOTP(pending.Secret, req.Code, time.Now(), 0)
	if !okCode {
		c.JSON(http.StatusBadRequest, gin.H{"error": "动态验证码不匹配，请核对手机时钟与输入"})
		return
	}
	vKey, err := s.vaultKeyBytes()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "获取加密密钥失败"})
		return
	}
	encSecret, err := security.EncryptSecret(vKey, pending.Secret)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "加密 MFA 密钥失败"})
		return
	}
	recoveryPlain, recoveryHashesJSON, err := security.GenerateRecoveryCodes(8)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "生成应急恢复码失败"})
		return
	}
	if err := s.opts.Store.UpdateUserMFA(u.ID, true, encSecret, recoveryHashesJSON); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	_ = s.opts.Store.UpdateUserLastTOTPStep(u.ID, step)

	s.authState.mu.Lock()
	delete(s.authState.mfaPending, u.ID)
	s.authState.mu.Unlock()

	s.opts.Store.RecordOpLog(u.ID, u.Username, u.Role, "MFA_ENABLE", "profile", "已开启 TOTP 双因子认证", c.ClientIP(), "success")
	c.JSON(http.StatusOK, gin.H{
		"ok":             true,
		"recovery_codes": recoveryPlain,
	})
}

func (s *Server) handleMFADisable(c *gin.Context) {
	u := currentUser(c)
	var req struct {
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请提供当前密码或有效动态验证码"})
		return
	}
	verified := false
	if req.Code != "" && s.verifyUserMFACode(u, req.Code) {
		verified = true
	} else if u.AuthSource == "local" && req.Password != "" && store.VerifyPassword(u.PasswordHash, req.Password) {
		verified = true
	}
	if !verified {
		c.JSON(http.StatusForbidden, gin.H{"error": "密码或双因子验证码校验失败，无法关闭 MFA"})
		return
	}
	if err := s.opts.Store.UpdateUserMFA(u.ID, false, "", ""); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	s.opts.Store.RecordOpLog(u.ID, u.Username, u.Role, "MFA_DISABLE", "profile", "已关闭 TOTP 双因子认证", c.ClientIP(), "success")
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) handleAdminResetUserMFA(c *gin.Context) {
	id, err := parseUintParam(c, "id")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid user id"})
		return
	}
	target, err := s.opts.Store.GetUserByID(id)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "用户不存在"})
		return
	}
	if err := s.opts.Store.UpdateUserMFA(target.ID, false, "", ""); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	admin := currentUser(c)
	s.opts.Store.RecordOpLog(admin.ID, admin.Username, admin.Role, "MFA_ADMIN_RESET", "user:"+target.Username, "管理员应急重置用户双因子认证", c.ClientIP(), "success")
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// ==================== 3. 个人 SSH 公钥管理 ====================

func (s *Server) handleListUserSSHKeys(c *gin.Context) {
	u := currentUser(c)
	all := u.Role == store.RoleAdmin && (c.Query("all") == "1" || c.Query("all") == "true")
	items, err := s.opts.Store.ListUserSSHKeys(u.ID, all)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": items})
}

func (s *Server) handleCreateUserSSHKey(c *gin.Context) {
	u := currentUser(c)
	var req struct {
		Name      string `json:"name" binding:"required"`
		PublicKey string `json:"public_key" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请填写公钥名称与内容"})
		return
	}
	kt, norm, fp, err := security.ValidateUserSSHPublicKey(req.PublicKey)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	rec := &store.UserSSHKey{
		UserID:      u.ID,
		Username:    u.Username,
		Name:        strings.TrimSpace(req.Name),
		KeyType:     kt,
		PublicKey:   norm,
		Fingerprint: fp,
	}
	if err := s.opts.Store.CreateUserSSHKey(rec); err != nil {
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
		return
	}
	s.opts.Store.RecordOpLog(u.ID, u.Username, u.Role, "SSH_KEY_ADD", "profile",
		fmt.Sprintf("绑定个人 SSH 公钥 %s (%s)", rec.Name, rec.Fingerprint), c.ClientIP(), "success")
	c.JSON(http.StatusCreated, gin.H{"key": rec})
}

func (s *Server) handleDeleteUserSSHKey(c *gin.Context) {
	u := currentUser(c)
	id, err := parseUintParam(c, "id")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid key id"})
		return
	}
	if err := s.opts.Store.DeleteUserSSHKey(id, u.ID, u.Role == store.RoleAdmin); err != nil {
		if err == store.ErrNotFound {
			c.JSON(http.StatusNotFound, gin.H{"error": "SSH 公钥不存在"})
			return
		}
		c.JSON(http.StatusForbidden, gin.H{"error": err.Error()})
		return
	}
	s.opts.Store.RecordOpLog(u.ID, u.Username, u.Role, "SSH_KEY_DELETE", fmt.Sprintf("ssh_key:%d", id), "删除个人 SSH 公钥", c.ClientIP(), "success")
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// ==================== 4. LDAP / OIDC / 全局安全策略管理 ====================

func (s *Server) handleGetAuthSecuritySettings(c *gin.Context) {
	cfg := s.opts.Store.GetAuthSecuritySettings()
	c.JSON(http.StatusOK, gin.H{"settings": cfg})
}

func (s *Server) handleUpdateAuthSecuritySettings(c *gin.Context) {
	var req struct {
		RequireMFAAll     *bool `json:"require_mfa_all"`
		RequireMFAGateway *bool `json:"require_mfa_gateway"`
		LDAP              *struct {
			Enabled       bool   `json:"enabled"`
			URL           string `json:"url"`
			StartTLS      bool   `json:"start_tls"`
			SkipTLSVerify bool   `json:"skip_tls_verify"`
			BindDN        string `json:"bind_dn"`
			BindPassword  string `json:"bind_password"` // 留空则保持原加密密码不变
			BaseDN        string `json:"base_dn"`
			UserFilter    string `json:"user_filter"`
			DisplayAttr   string `json:"display_attr"`
			AdminGroupDN  string `json:"admin_group_dn"`
		} `json:"ldap"`
		OIDC *struct {
			Enabled         bool   `json:"enabled"`
			ProviderPreset  string `json:"provider_preset"`
			ProviderName    string `json:"provider_name"`
			IssuerURL       string `json:"issuer_url"`
			AuthURL         string `json:"auth_url"`
			TokenURL        string `json:"token_url"`
			UserInfoURL     string `json:"userinfo_url"`
			ClientID        string `json:"client_id"`
			ClientSecret    string `json:"client_secret"` // 留空保持原加密密钥不变
			RedirectURL     string `json:"redirect_url"`
			Scopes          string `json:"scopes"`
			UsernameClaim   string `json:"username_claim"`
			DisplayClaim    string `json:"display_claim"`
			AdminGroupClaim string `json:"admin_group_claim"`
			AdminGroupValue string `json:"admin_group_value"`
			SyncGroups      bool   `json:"sync_groups"`
		} `json:"oidc"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "参数格式错误"})
		return
	}

	cur := s.opts.Store.GetAuthSecuritySettings()
	vKey, err := s.vaultKeyBytes()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "初始化加密主密钥失败"})
		return
	}
	if req.RequireMFAAll != nil {
		cur.RequireMFAAll = *req.RequireMFAAll
	}
	if req.RequireMFAGateway != nil {
		cur.RequireMFAGateway = *req.RequireMFAGateway
	}
	if req.LDAP != nil {
		cur.LDAP.Enabled = req.LDAP.Enabled
		cur.LDAP.URL = strings.TrimSpace(req.LDAP.URL)
		cur.LDAP.StartTLS = req.LDAP.StartTLS
		cur.LDAP.SkipTLSVerify = req.LDAP.SkipTLSVerify
		cur.LDAP.BindDN = strings.TrimSpace(req.LDAP.BindDN)
		cur.LDAP.BaseDN = strings.TrimSpace(req.LDAP.BaseDN)
		cur.LDAP.UserFilter = strings.TrimSpace(req.LDAP.UserFilter)
		cur.LDAP.DisplayAttr = strings.TrimSpace(req.LDAP.DisplayAttr)
		cur.LDAP.AdminGroupDN = strings.TrimSpace(req.LDAP.AdminGroupDN)
		if req.LDAP.BindPassword != "" {
			enc, err := security.EncryptSecret(vKey, req.LDAP.BindPassword)
			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"error": "加密 LDAP 密码失败"})
				return
			}
			cur.LDAP.BindPasswordEnc = enc
		}
	}
	if req.OIDC != nil {
		cur.OIDC.Enabled = req.OIDC.Enabled
		cur.OIDC.ProviderPreset = strings.TrimSpace(req.OIDC.ProviderPreset)
		cur.OIDC.ProviderName = strings.TrimSpace(req.OIDC.ProviderName)
		cur.OIDC.IssuerURL = strings.TrimSpace(req.OIDC.IssuerURL)
		cur.OIDC.AuthURL = strings.TrimSpace(req.OIDC.AuthURL)
		cur.OIDC.TokenURL = strings.TrimSpace(req.OIDC.TokenURL)
		cur.OIDC.UserInfoURL = strings.TrimSpace(req.OIDC.UserInfoURL)
		cur.OIDC.ClientID = strings.TrimSpace(req.OIDC.ClientID)
		cur.OIDC.RedirectURL = strings.TrimSpace(req.OIDC.RedirectURL)
		cur.OIDC.Scopes = strings.TrimSpace(req.OIDC.Scopes)
		cur.OIDC.UsernameClaim = strings.TrimSpace(req.OIDC.UsernameClaim)
		cur.OIDC.DisplayClaim = strings.TrimSpace(req.OIDC.DisplayClaim)
		cur.OIDC.AdminGroupClaim = strings.TrimSpace(req.OIDC.AdminGroupClaim)
		cur.OIDC.AdminGroupValue = strings.TrimSpace(req.OIDC.AdminGroupValue)
		cur.OIDC.SyncGroups = req.OIDC.SyncGroups
		if req.OIDC.ClientSecret != "" {
			enc, err := security.EncryptSecret(vKey, req.OIDC.ClientSecret)
			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"error": "加密 OIDC ClientSecret 失败"})
				return
			}
			cur.OIDC.ClientSecretEnc = enc
		}
	}

	if err := s.opts.Store.SaveAuthSecuritySettings(cur); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	u := currentUser(c)
	s.opts.Store.RecordOpLog(u.ID, u.Username, u.Role, "AUTH_SECURITY_UPDATE", "auth_security",
		fmt.Sprintf("require_mfa_all=%v ldap=%v oidc=%v", cur.RequireMFAAll, cur.LDAP.Enabled, cur.OIDC.Enabled), c.ClientIP(), "success")
	c.JSON(http.StatusOK, gin.H{"settings": s.opts.Store.GetAuthSecuritySettings()})
}

func (s *Server) handleTestLDAP(c *gin.Context) {
	cfg := s.opts.Store.GetAuthSecuritySettings().LDAP
	vKey, _ := s.vaultKeyBytes()
	bindPass, _ := security.DecryptSecret(vKey, cfg.BindPasswordEnc)
	if err := security.TestLDAPConnection(cfg, bindPass); err != nil {
		c.JSON(http.StatusOK, gin.H{"ok": false, "error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// ==================== 5. 用户组 & 细粒度资产授权规则 API ====================

func (s *Server) handleListUserGroups(c *gin.Context) {
	items, err := s.opts.Store.ListUserGroups()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": items})
}

func (s *Server) handleCreateUserGroup(c *gin.Context) {
	var req struct {
		Name        string `json:"name" binding:"required"`
		Description string `json:"description"`
		MemberIDs   []uint `json:"member_ids"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请填写用户组名称"})
		return
	}
	u := currentUser(c)
	g, err := s.opts.Store.CreateUserGroup(req.Name, req.Description, u.Username, req.MemberIDs)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	s.opts.Store.RecordOpLog(u.ID, u.Username, u.Role, "RBAC_GROUP_CREATE", "group:"+g.Name, fmt.Sprintf("成员数=%d", len(req.MemberIDs)), c.ClientIP(), "success")
	c.JSON(http.StatusCreated, gin.H{"group": g})
}

func (s *Server) handleUpdateUserGroup(c *gin.Context) {
	id, err := parseUintParam(c, "id")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid group id"})
		return
	}
	var req struct {
		Name        string `json:"name"`
		Description string `json:"description"`
		MemberIDs   []uint `json:"member_ids"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "参数格式错误"})
		return
	}
	g, err := s.opts.Store.UpdateUserGroup(id, req.Name, req.Description, req.MemberIDs)
	if err != nil {
		if err == store.ErrNotFound {
			c.JSON(http.StatusNotFound, gin.H{"error": "用户组不存在"})
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	u := currentUser(c)
	s.opts.Store.RecordOpLog(u.ID, u.Username, u.Role, "RBAC_GROUP_UPDATE", "group:"+g.Name, "更新用户组与成员", c.ClientIP(), "success")
	c.JSON(http.StatusOK, gin.H{"group": g})
}

func (s *Server) handleDeleteUserGroup(c *gin.Context) {
	id, err := parseUintParam(c, "id")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid group id"})
		return
	}
	if err := s.opts.Store.DeleteUserGroup(id); err != nil {
		if err == store.ErrNotFound {
			c.JSON(http.StatusNotFound, gin.H{"error": "用户组不存在"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	u := currentUser(c)
	s.opts.Store.RecordOpLog(u.ID, u.Username, u.Role, "RBAC_GROUP_DELETE", fmt.Sprintf("group:%d", id), "删除用户组", c.ClientIP(), "success")
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) handleListAccessPolicies(c *gin.Context) {
	items, err := s.opts.Store.ListAccessPolicies()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": items})
}

func parseOptionalTime(raw string) (*time.Time, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	for _, layout := range []string{time.RFC3339, "2006-01-02T15:04", "2006-01-02 15:04:05", "2006-01-02"} {
		if t, err := time.ParseInLocation(layout, raw, time.Local); err == nil {
			return &t, nil
		}
	}
	return nil, fmt.Errorf("无法解析时间格式 %q", raw)
}

func (s *Server) handleCreateAccessPolicy(c *gin.Context) {
	var req struct {
		Name              string `json:"name" binding:"required"`
		Enabled           *bool  `json:"enabled"`
		UserID            *uint  `json:"user_id"`
		UserGroupID       *uint  `json:"user_group_id"`
		AssetID           *uint  `json:"asset_id"`
		AssetGroup        string `json:"asset_group"`
		AllowSSH          *bool  `json:"allow_ssh"`
		AllowSFTPUpload   *bool  `json:"allow_sftp_upload"`
		AllowSFTPDownload *bool  `json:"allow_sftp_download"`
		AllowSFTPDelete   *bool  `json:"allow_sftp_delete"`
		ForceBlockDanger  *bool  `json:"force_block_danger"`
		StartsAt          string `json:"starts_at"`
		ExpiresAt         string `json:"expires_at"`
		Comment           string `json:"comment"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请填写授权规则名称"})
		return
	}
	startsAt, err := parseOptionalTime(req.StartsAt)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	expiresAt, err := parseOptionalTime(req.ExpiresAt)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	boolDef := func(p *bool, def bool) bool {
		if p != nil {
			return *p
		}
		return def
	}
	u := currentUser(c)
	p := &store.AccessPolicy{
		Name:              strings.TrimSpace(req.Name),
		Enabled:           boolDef(req.Enabled, true),
		UserID:            req.UserID,
		UserGroupID:       req.UserGroupID,
		AssetID:           req.AssetID,
		AssetGroup:        strings.TrimSpace(req.AssetGroup),
		AllowSSH:          boolDef(req.AllowSSH, true),
		AllowSFTPUpload:   boolDef(req.AllowSFTPUpload, true),
		AllowSFTPDownload: boolDef(req.AllowSFTPDownload, true),
		AllowSFTPDelete:   boolDef(req.AllowSFTPDelete, false),
		ForceBlockDanger:  boolDef(req.ForceBlockDanger, true),
		StartsAt:          startsAt,
		ExpiresAt:         expiresAt,
		Comment:           strings.TrimSpace(req.Comment),
		CreatedBy:         u.Username,
	}
	if err := s.opts.Store.CreateAccessPolicy(p); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	s.opts.Store.RecordOpLog(u.ID, u.Username, u.Role, "RBAC_POLICY_CREATE", "policy:"+p.Name, "创建细粒度资产授权规则", c.ClientIP(), "success")
	c.JSON(http.StatusCreated, gin.H{"policy": p})
}

func (s *Server) handleUpdateAccessPolicy(c *gin.Context) {
	id, err := parseUintParam(c, "id")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid policy id"})
		return
	}
	var req map[string]any
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "参数格式错误"})
		return
	}
	allowed := map[string]bool{
		"name": true, "enabled": true, "user_id": true, "user_group_id": true,
		"asset_id": true, "asset_group": true, "allow_ssh": true,
		"allow_sftp_upload": true, "allow_sftp_download": true, "allow_sftp_delete": true,
		"force_block_danger": true, "comment": true,
	}
	updates := make(map[string]any)
	for k, v := range req {
		if allowed[k] {
			updates[k] = v
		}
	}
	if raw, ok := req["starts_at"].(string); ok {
		t, err := parseOptionalTime(raw)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		updates["starts_at"] = t
	}
	if raw, ok := req["expires_at"].(string); ok {
		t, err := parseOptionalTime(raw)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		updates["expires_at"] = t
	}
	updated, err := s.opts.Store.UpdateAccessPolicy(id, updates)
	if err != nil {
		if err == store.ErrNotFound {
			c.JSON(http.StatusNotFound, gin.H{"error": "授权规则不存在"})
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	u := currentUser(c)
	s.opts.Store.RecordOpLog(u.ID, u.Username, u.Role, "RBAC_POLICY_UPDATE", "policy:"+updated.Name, "更新细粒度资产授权规则", c.ClientIP(), "success")
	c.JSON(http.StatusOK, gin.H{"policy": updated})
}

func (s *Server) handleDeleteAccessPolicy(c *gin.Context) {
	id, err := parseUintParam(c, "id")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid policy id"})
		return
	}
	if err := s.opts.Store.DeleteAccessPolicy(id); err != nil {
		if err == store.ErrNotFound {
			c.JSON(http.StatusNotFound, gin.H{"error": "授权规则不存在"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	u := currentUser(c)
	s.opts.Store.RecordOpLog(u.ID, u.Username, u.Role, "RBAC_POLICY_DELETE", fmt.Sprintf("policy:%d", id), "删除细粒度资产授权规则", c.ClientIP(), "success")
	c.JSON(http.StatusOK, gin.H{"ok": true})
}
