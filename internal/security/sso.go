package security

import (
	"context"
	"crypto/rsa"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"op-audit/internal/store"

	"github.com/go-ldap/ldap/v3"
	"golang.org/x/crypto/ssh"
)

// ValidateUserSSHPublicKey 严格解析并安全校验用户 SSH 公钥（拒绝不安全的 DSA 及 <2048 位 RSA 弱密钥）
func ValidateUserSSHPublicKey(raw string) (keyType, normalized, fingerprint string, err error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", "", errors.New("SSH 公钥内容不能为空")
	}
	pub, comment, _, _, err := ssh.ParseAuthorizedKey([]byte(raw))
	if err != nil {
		return "", "", "", fmt.Errorf("SSH 公钥格式无效: %w", err)
	}
	kt := pub.Type()
	switch kt {
	case ssh.KeyAlgoED25519, ssh.KeyAlgoSKED25519,
		ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521, ssh.KeyAlgoSKECDSA256:
		// 现代强算法，允许
	case ssh.KeyAlgoRSA:
		// 检查 RSA 密钥长度 >= 2048 bit
		if cp, ok := pub.(ssh.CryptoPublicKey); ok {
			if rk, ok := cp.CryptoPublicKey().(*rsa.PublicKey); ok {
				if rk.N.BitLen() < 2048 {
					return "", "", "", fmt.Errorf("安全策略拒绝长度小于 2048 位的弱 RSA 公钥（当前 %d 位）", rk.N.BitLen())
				}
			}
		}
	default:
		return "", "", "", fmt.Errorf("安全策略不支持的 SSH 公钥算法 %q（请使用 ed25519、ecdsa 或 >=2048 位 rsa）", kt)
	}

	fp := ssh.FingerprintSHA256(pub)
	norm := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
	if strings.TrimSpace(comment) != "" {
		norm = norm + " " + strings.TrimSpace(comment)
	}
	return kt, norm, fp, nil
}

// ==================== LDAP / Active Directory 认证 ====================

type ExternalIdentity struct {
	Username    string
	DisplayName string
	Role        string
	Groups      []string
}

func dialLDAP(cfg store.LDAPConfig) (*ldap.Conn, error) {
	rawURL := strings.TrimSpace(cfg.URL)
	if rawURL == "" {
		return nil, errors.New("LDAP URL 未配置")
	}
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "ldap" && u.Scheme != "ldaps") {
		return nil, errors.New("LDAP URL 必须以 ldap:// 或 ldaps:// 开头")
	}
	tlsCfg := &tls.Config{
		InsecureSkipVerify: cfg.SkipTLSVerify,
		ServerName:         u.Hostname(),
	}
	dialer := &net.Dialer{Timeout: 8 * time.Second}
	var conn *ldap.Conn
	if u.Scheme == "ldaps" {
		conn, err = ldap.DialURL(rawURL, ldap.DialWithDialer(dialer), ldap.DialWithTLSConfig(tlsCfg))
	} else {
		conn, err = ldap.DialURL(rawURL, ldap.DialWithDialer(dialer))
		if err == nil && cfg.StartTLS {
			if tlsErr := conn.StartTLS(tlsCfg); tlsErr != nil {
				_ = conn.Close()
				return nil, fmt.Errorf("LDAP StartTLS 失败: %w", tlsErr)
			}
		}
	}
	if err != nil {
		return nil, fmt.Errorf("连接 LDAP 服务器失败: %w", err)
	}
	conn.SetTimeout(8 * time.Second)
	return conn, nil
}

func TestLDAPConnection(cfg store.LDAPConfig, bindPassword string) error {
	conn, err := dialLDAP(cfg)
	if err != nil {
		return err
	}
	defer conn.Close()
	if strings.TrimSpace(cfg.BindDN) != "" {
		if err := conn.Bind(cfg.BindDN, bindPassword); err != nil {
			return fmt.Errorf("LDAP 管理员 Bind 失败: %w", err)
		}
	}
	if strings.TrimSpace(cfg.BaseDN) == "" {
		return errors.New("BaseDN 不能为空")
	}
	sr := ldap.NewSearchRequest(cfg.BaseDN, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 5, false, "(objectClass=*)", []string{"dn"}, nil)
	if _, err := conn.Search(sr); err != nil {
		return fmt.Errorf("校验 BaseDN 失败: %w", err)
	}
	return nil
}

// AuthenticateLDAP 使用严格的 EscapeFilter 防止 LDAP 注入，并拒绝空密码防止匿名绑定绕过
func AuthenticateLDAP(cfg store.LDAPConfig, bindPassword, username, password string) (*ExternalIdentity, error) {
	username = strings.TrimSpace(username)
	if username == "" || password == "" {
		return nil, errors.New("用户名与密码不能为空")
	}
	if !cfg.Enabled {
		return nil, errors.New("LDAP 未启用")
	}
	conn, err := dialLDAP(cfg)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	if strings.TrimSpace(cfg.BindDN) != "" {
		if err := conn.Bind(cfg.BindDN, bindPassword); err != nil {
			return nil, fmt.Errorf("LDAP 服务账号认证失败: %w", err)
		}
	}

	filterTpl := strings.TrimSpace(cfg.UserFilter)
	if filterTpl == "" {
		filterTpl = "(uid=%s)"
	}
	escapedUser := ldap.EscapeFilter(username)
	filter := strings.ReplaceAll(filterTpl, "%s", escapedUser)

	displayAttr := strings.TrimSpace(cfg.DisplayAttr)
	if displayAttr == "" {
		displayAttr = "cn"
	}
	sr := ldap.NewSearchRequest(
		cfg.BaseDN,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		2, 8, false,
		filter,
		[]string{"dn", displayAttr, "memberOf"},
		nil,
	)
	res, err := conn.Search(sr)
	if err != nil {
		return nil, fmt.Errorf("LDAP 查询用户失败: %w", err)
	}
	if len(res.Entries) != 1 {
		return nil, errors.New("LDAP 账号不存在或不唯一")
	}
	entry := res.Entries[0]
	if err := conn.Bind(entry.DN, password); err != nil {
		return nil, errors.New("LDAP 账号或密码错误")
	}

	displayName := entry.GetAttributeValue(displayAttr)
	if displayName == "" {
		displayName = username
	}
	role := store.RoleViewer
	if adminGroup := strings.TrimSpace(cfg.AdminGroupDN); adminGroup != "" {
		for _, g := range entry.GetAttributeValues("memberOf") {
			if strings.EqualFold(strings.TrimSpace(g), adminGroup) {
				role = store.RoleAdmin
				break
			}
		}
	}
	return &ExternalIdentity{
		Username:    username,
		DisplayName: displayName,
		Role:        role,
	}, nil
}

// ==================== OIDC / OAuth2 单点登录 ====================

type ResolvedOIDCEndpoints struct {
	AuthURL     string
	TokenURL    string
	UserInfoURL string
}

func ResolveOIDCEndpoints(ctx context.Context, cfg store.OIDCConfig) (*ResolvedOIDCEndpoints, error) {
	ep := &ResolvedOIDCEndpoints{
		AuthURL:     strings.TrimSpace(cfg.AuthURL),
		TokenURL:    strings.TrimSpace(cfg.TokenURL),
		UserInfoURL: strings.TrimSpace(cfg.UserInfoURL),
	}
	if ep.AuthURL != "" && ep.TokenURL != "" && ep.UserInfoURL != "" {
		return ep, nil
	}
	issuer := strings.TrimRight(strings.TrimSpace(cfg.IssuerURL), "/")
	if issuer == "" {
		return nil, errors.New("OIDC IssuerURL 或端点地址未配置")
	}
	u, err := url.Parse(issuer)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, errors.New("OIDC IssuerURL 必须为 http 或 https 地址")
	}
	discURL := issuer + "/.well-known/openid-configuration"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, discURL, nil)
	if err != nil {
		return nil, err
	}
	cli := &http.Client{Timeout: 8 * time.Second}
	resp, err := cli.Do(req)
	if err != nil {
		return nil, fmt.Errorf("请求 OIDC Discovery 失败: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("OIDC Discovery 返回 HTTP %d", resp.StatusCode)
	}
	var doc struct {
		AuthURL     string `json:"authorization_endpoint"`
		TokenURL    string `json:"token_endpoint"`
		UserInfoURL string `json:"userinfo_endpoint"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&doc); err != nil {
		return nil, fmt.Errorf("解析 OIDC Discovery 文档失败: %w", err)
	}
	if ep.AuthURL == "" {
		ep.AuthURL = doc.AuthURL
	}
	if ep.TokenURL == "" {
		ep.TokenURL = doc.TokenURL
	}
	if ep.UserInfoURL == "" {
		ep.UserInfoURL = doc.UserInfoURL
	}
	if ep.AuthURL == "" || ep.TokenURL == "" {
		return nil, errors.New("OIDC Discovery 缺少 authorization_endpoint 或 token_endpoint")
	}
	return ep, nil
}

func BuildOIDCAuthURL(ep *ResolvedOIDCEndpoints, cfg store.OIDCConfig, redirectURL, state, nonce string) (string, error) {
	u, err := url.Parse(ep.AuthURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return "", errors.New("无效的 OIDC authorization_endpoint")
	}
	scopes := strings.TrimSpace(cfg.Scopes)
	if scopes == "" {
		scopes = "openid profile email"
	}
	q := u.Query()
	q.Set("response_type", "code")
	q.Set("client_id", cfg.ClientID)
	q.Set("redirect_uri", redirectURL)
	q.Set("scope", scopes)
	q.Set("state", state)
	q.Set("nonce", nonce)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

func ExchangeOIDCCode(ctx context.Context, ep *ResolvedOIDCEndpoints, cfg store.OIDCConfig, clientSecret, redirectURL, code string) (*ExternalIdentity, error) {
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", redirectURL)
	form.Set("client_id", cfg.ClientID)
	if clientSecret != "" {
		form.Set("client_secret", clientSecret)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, ep.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	cli := &http.Client{Timeout: 10 * time.Second}
	resp, err := cli.Do(req)
	if err != nil {
		return nil, fmt.Errorf("OIDC 换取 Token 失败: %w", err)
	}
	defer resp.Body.Close()
	rawTok, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("OIDC Token 端点返回 HTTP %d", resp.StatusCode)
	}

	var tokResp struct {
		AccessToken string `json:"access_token"`
		IDToken     string `json:"id_token"`
	}
	if err := json.Unmarshal(rawTok, &tokResp); err != nil {
		return nil, fmt.Errorf("解析 OIDC Token 响应失败: %w", err)
	}

	claims := make(map[string]any)
	// 若提供 UserInfo 端点，优先用 access_token 直接拉取服务端权威用户信息（无需信任本地解析的未验签 JWT）
	if ep.UserInfoURL != "" && tokResp.AccessToken != "" {
		uReq, err := http.NewRequestWithContext(ctx, http.MethodGet, ep.UserInfoURL, nil)
		if err != nil {
			return nil, err
		}
		uReq.Header.Set("Authorization", "Bearer "+tokResp.AccessToken)
		uReq.Header.Set("Accept", "application/json")
		uResp, err := cli.Do(uReq)
		if err != nil {
			return nil, fmt.Errorf("请求 OIDC UserInfo 失败: %w", err)
		}
		defer uResp.Body.Close()
		if uResp.StatusCode < 200 || uResp.StatusCode >= 300 {
			return nil, fmt.Errorf("OIDC UserInfo 返回 HTTP %d", uResp.StatusCode)
		}
		if err := json.NewDecoder(io.LimitReader(uResp.Body, 1<<20)).Decode(&claims); err != nil {
			return nil, fmt.Errorf("解析 OIDC UserInfo 失败: %w", err)
		}
	} else if tokResp.IDToken != "" {
		// 仅在由受信任 Token 端点经 HTTPS/后端直连返回时提取 ID Token Claims
		parts := strings.Split(tokResp.IDToken, ".")
		if len(parts) == 3 {
			if payload, err := base64.RawURLEncoding.DecodeString(parts[1]); err == nil {
				_ = json.Unmarshal(payload, &claims)
			}
		}
	}

	userClaim := strings.TrimSpace(cfg.UsernameClaim)
	if userClaim == "" {
		userClaim = "preferred_username"
	}
	displayClaim := strings.TrimSpace(cfg.DisplayClaim)
	if displayClaim == "" {
		displayClaim = "name"
	}

	username := claimAsString(claims[userClaim])
	if username == "" {
		username = claimAsString(claims["email"])
	}
	if username == "" {
		username = claimAsString(claims["sub"])
	}
	if username == "" {
		return nil, errors.New("OIDC 用户信息中未找到可用用户名字段")
	}
	displayName := claimAsString(claims[displayClaim])
	if displayName == "" {
		displayName = username
	}

	role := store.RoleViewer
	groupClaim := strings.TrimSpace(cfg.AdminGroupClaim)
	if groupClaim == "" && cfg.SyncGroups {
		groupClaim = "groups"
	}

	var extractedGroups []string
	if groupClaim != "" {
		extractedGroups = extractClaimGroups(claims[groupClaim])
	}

	if len(extractedGroups) > 0 && strings.TrimSpace(cfg.AdminGroupValue) != "" {
		wantValues := make([]string, 0, 4)
		for _, item := range strings.Split(cfg.AdminGroupValue, ",") {
			if v := strings.TrimSpace(item); v != "" {
				wantValues = append(wantValues, v)
			}
		}
	matchAdmin:
		for _, g := range extractedGroups {
			for _, want := range wantValues {
				if strings.EqualFold(g, want) {
					role = store.RoleAdmin
					break matchAdmin
				}
			}
		}
	}
	return &ExternalIdentity{
		Username:    username,
		DisplayName: displayName,
		Role:        role,
		Groups:      extractedGroups,
	}, nil
}

func extractClaimGroups(raw any) []string {
	var out []string
	seen := make(map[string]bool)
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" || len(out) >= 50 {
			return
		}
		key := strings.ToLower(s)
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, s)
	}
	switch v := raw.(type) {
	case string:
		for _, seg := range strings.Split(v, ",") {
			add(seg)
		}
	case []string:
		for _, item := range v {
			add(item)
		}
	case []any:
		for _, item := range v {
			add(claimAsString(item))
		}
	}
	return out
}

func claimAsString(v any) string {
	if s, ok := v.(string); ok {
		return strings.TrimSpace(s)
	}
	return ""
}
