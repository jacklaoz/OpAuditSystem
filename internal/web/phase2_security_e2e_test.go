package web_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"op-audit/internal/security"
	"op-audit/internal/store"
	"op-audit/internal/web"

	"github.com/gorilla/websocket"
	"golang.org/x/crypto/ssh"
)

func TestPhase2MFASSOPubkeyAndFineGrainedRBACE2E(t *testing.T) {
	dir := t.TempDir()
	recordsDir := filepath.Join(dir, "records")
	sftpDir := filepath.Join(dir, "sftp-work")
	_ = os.MkdirAll(recordsDir, 0750)
	_ = os.MkdirAll(sftpDir, 0750)
	rulesPath := filepath.Join(dir, "rules.yaml")
	_ = os.WriteFile(rulesPath, []byte("version: \"3.0\"\nrecording:\n  enabled: true\n"), 0640)

	st, err := store.Open(filepath.Join(dir, "phase2.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()
	_, _ = st.EnsureDefaultUsers("Admin@123456", "Viewer@123456")

	webSrv := web.NewServer(web.ServerOptions{
		Store:          st,
		RulesPath:      rulesPath,
		RecordsDir:     recordsDir,
		JWTSecret:      "phase2-security-test-secret-0123456789",
		SSHGatewayAddr: "127.0.0.1:0",
	})
	defer webSrv.Close()
	gwAddr := webSrv.SSHGatewayAddr()

	httpSrv := httptest.NewServer(webSrv.Engine())
	defer httpSrv.Close()

	noRedirectCli := &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	doJSON := func(method, path, token string, body any) (int, string, map[string]any) {
		var r io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			r = bytes.NewReader(b)
		}
		req, _ := http.NewRequest(method, httpSrv.URL+path, r)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		var out map[string]any
		_ = json.Unmarshal(raw, &out)
		return resp.StatusCode, string(raw), out
	}

	// 登录 admin 与 viewer
	_, _, aLogin := doJSON("POST", "/api/v1/auth/login", "", map[string]string{"username": "admin", "password": "Admin@123456"})
	adminTok := aLogin["token"].(string)
	_, _, vLogin := doJSON("POST", "/api/v1/auth/login", "", map[string]string{"username": "viewer", "password": "Viewer@123456"})
	viewerTok := vLogin["token"].(string)
	viewerUserID := uint(vLogin["user"].(map[string]any)["id"].(float64))

	// ==================== 1. 暴力破解锁定防护 (LoginGuard) ====================
	for i := 0; i < 6; i++ {
		c, _, _ := doJSON("POST", "/api/v1/auth/login", "", map[string]string{"username": "brute_target", "password": "wrong"})
		if c != http.StatusUnauthorized {
			t.Fatalf("attempt %d expected 401, got %d", i+1, c)
		}
	}
	if c, _, _ := doJSON("POST", "/api/v1/auth/login", "", map[string]string{"username": "brute_target", "password": "wrong"}); c != http.StatusTooManyRequests {
		t.Fatalf("expected 429 lockout after 6 failed attempts, got %d", c)
	}

	// ==================== 2. TOTP MFA 绑定 + 预认证令牌隔离 + 30s 防重放 + 一次性恢复码销毁 ====================
	code, _, setupRes := doJSON("POST", "/api/v1/profile/mfa/setup", adminTok, nil)
	if code != 200 || !strings.HasPrefix(setupRes["qr_data_url"].(string), "data:image/png;base64,") {
		t.Fatalf("mfa setup failed: %d %v", code, setupRes)
	}
	totpSecret := setupRes["secret"].(string)
	curStep := time.Now().Unix() / 30
	setupCode, err := security.ComputeTOTP(totpSecret, curStep-1) // 用前一个有效窗口码激活，留出 curStep 给登录测试
	if err != nil {
		t.Fatalf("compute totp: %v", err)
	}
	code, _, enableRes := doJSON("POST", "/api/v1/profile/mfa/enable", adminTok, map[string]string{"code": setupCode})
	if code != 200 || enableRes["ok"] != true {
		t.Fatalf("mfa enable failed: %d %v", code, enableRes)
	}
	recCodesRaw := enableRes["recovery_codes"].([]any)
	if len(recCodesRaw) != 8 {
		t.Fatalf("expected 8 recovery codes, got %d", len(recCodesRaw))
	}
	firstRecovery := recCodesRaw[0].(string)

	// 再次登录 admin：仅密码应返回 mfa_required=true，不直接发会话 JWT
	code, _, step1 := doJSON("POST", "/api/v1/auth/login", "", map[string]string{"username": "admin", "password": "Admin@123456"})
	if code != 200 || step1["mfa_required"] != true || step1["mfa_token"] == "" {
		t.Fatalf("expected mfa_required step1, got %d %v", code, step1)
	}
	mfaTok := step1["mfa_token"].(string)

	// 安全测试：严禁拿 scope=mfa 的预认证令牌越权访问任何受保护 API！
	if c, _, _ := doJSON("GET", "/api/v1/ssh/assets", mfaTok, nil); c != http.StatusUnauthorized {
		t.Fatalf("SECURITY FAILURE: mfa pre-auth token accessed protected API with status %d", c)
	}

	// 使用当前时间片 TOTP 通过二次验证
	loginOTP, _ := security.ComputeTOTP(totpSecret, curStep)
	code, _, step2 := doJSON("POST", "/api/v1/auth/mfa/verify", "", map[string]string{"mfa_token": mfaTok, "code": loginOTP})
	if code != 200 || step2["token"] == "" {
		t.Fatalf("mfa verify failed: %d %v", code, step2)
	}
	adminTok = step2["token"].(string)

	// 安全防重放测试：立即重放完全相同的 6 位 TOTP 必须被拒绝 (401)！
	code, _, _ = doJSON("POST", "/api/v1/auth/mfa/verify", "", map[string]string{"mfa_token": mfaTok, "code": loginOTP})
	if code != http.StatusUnauthorized {
		t.Fatalf("SECURITY FAILURE: replayed TOTP code was accepted (%d)", code)
	}

	// 应急恢复码单次有效：第一次通过，第二次立即失效
	code, _, recLogin := doJSON("POST", "/api/v1/auth/mfa/verify", "", map[string]string{"mfa_token": mfaTok, "code": firstRecovery})
	if code != 200 || recLogin["token"] == "" {
		t.Fatalf("recovery code login failed: %d %v", code, recLogin)
	}
	if c, _, _ := doJSON("POST", "/api/v1/auth/mfa/verify", "", map[string]string{"mfa_token": mfaTok, "code": firstRecovery}); c != http.StatusUnauthorized {
		t.Fatalf("SECURITY FAILURE: reused recovery code was accepted (%d)", c)
	}

	// ==================== 3. 细粒度 RBAC (用户组 + 过期自动回收 + SFTP 上传/下载/删除分离) ====================
	mockSSH := startMockSSHSFTPServer(t, "ops", "RbacPass!2026")
	code, _, assetRes := doJSON("POST", "/api/v1/ssh/assets", adminTok, map[string]any{
		"name": "prod-rbac-node", "host": mockSSH.addr, "port": mockSSH.port,
		"group_name": "prod-strict", "username": "ops", "auth_type": "password", "secret": "RbacPass!2026",
		"allow_viewer": false, "block_dangerous": true,
	})
	if code != http.StatusCreated {
		t.Fatalf("create asset failed: %d %v", code, assetRes)
	}
	assetID := uint(assetRes["asset"].(map[string]any)["id"].(float64))

	// 创建用户组并加入 viewer
	code, _, grpRes := doJSON("POST", "/api/v1/rbac/groups", adminTok, map[string]any{
		"name": "sre-group", "description": "SRE 运维组", "member_ids": []uint{viewerUserID},
	})
	if code != http.StatusCreated {
		t.Fatalf("create user group failed: %d %v", code, grpRes)
	}
	groupID := uint(grpRes["group"].(map[string]any)["id"].(float64))

	// 3.1 绑定一条【已过期】的临时授权规则 -> viewer 依然必须被 403 拒绝！
	code, _, _ = doJSON("POST", "/api/v1/rbac/policies", adminTok, map[string]any{
		"name": "expired-temp-rule", "user_group_id": groupID, "asset_group": "prod-strict",
		"allow_ssh": true, "expires_at": time.Now().Add(-1 * time.Hour).Format(time.RFC3339),
	})
	if code != http.StatusCreated {
		t.Fatalf("create expired policy failed: %d", code)
	}
	if c, _, _ := doJSON("POST", "/api/v1/ssh/tickets", viewerTok, map[string]any{"asset_id": assetID}); c != http.StatusForbidden {
		t.Fatalf("SECURITY FAILURE: expired policy allowed viewer login (%d)", c)
	}

	// 3.2 绑定一条【生效中】的组级授权规则：允许 SSH + SFTP 上传，禁止 SFTP 下载与删除！
	code, _, _ = doJSON("POST", "/api/v1/rbac/policies", adminTok, map[string]any{
		"name":                "sre-upload-only-sftp",
		"user_group_id":       groupID,
		"asset_group":         "prod-strict",
		"allow_ssh":           true,
		"allow_sftp_upload":   true,
		"allow_sftp_download": false,
		"allow_sftp_delete":   false,
		"force_block_danger":  true,
		"expires_at":          time.Now().Add(2 * time.Hour).Format(time.RFC3339),
	})
	if code != http.StatusCreated {
		t.Fatalf("create active policy failed: %d", code)
	}

	// viewer 签发 WebSSH 票据并打开会话
	code, _, tkRes := doJSON("POST", "/api/v1/ssh/tickets", viewerTok, map[string]any{"asset_id": assetID, "cols": 80, "rows": 24})
	if code != 200 {
		t.Fatalf("expected viewer allowed via group policy, got %d %v", code, tkRes)
	}
	wsURL := "ws" + strings.TrimPrefix(httpSrv.URL, "http") + "/api/v1/ssh/ws?ticket=" + tkRes["ticket"].(string)
	wsConn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("dial ws: %v", err)
	}
	var sessUID string
	_ = wsConn.SetReadDeadline(time.Now().Add(5 * time.Second))
	for sessUID == "" {
		_, raw, err := wsConn.ReadMessage()
		if err != nil {
			t.Fatalf("read ws meta: %v", err)
		}
		var m map[string]any
		if json.Unmarshal(raw, &m) == nil && m["type"] == "meta" {
			sessUID, _ = m["session_uid"].(string)
		}
	}

	// SFTP 上传：策略允许 -> 200 OK
	var mp bytes.Buffer
	mw := multipart.NewWriter(&mp)
	_ = mw.WriteField("dir", sftpDir)
	part, _ := mw.CreateFormFile("file", "rbac.txt")
	_, _ = part.Write([]byte("rbac-sftp-content"))
	_ = mw.Close()
	upReq, _ := http.NewRequest("POST", httpSrv.URL+"/api/v1/ssh/sftp/"+sessUID+"/upload?dir="+sftpDir, &mp)
	upReq.Header.Set("Authorization", "Bearer "+viewerTok)
	upReq.Header.Set("Content-Type", mw.FormDataContentType())
	upResp, _ := http.DefaultClient.Do(upReq)
	_ = upResp.Body.Close()
	if upResp.StatusCode != 200 {
		t.Fatalf("expected viewer SFTP upload allowed (200), got %d", upResp.StatusCode)
	}

	// SFTP 下载：策略禁止 -> 必须返回 403！
	dlReq, _ := http.NewRequest("GET", httpSrv.URL+"/api/v1/ssh/sftp/"+sessUID+"/download?path="+filepath.Join(sftpDir, "rbac.txt"), nil)
	dlReq.Header.Set("Authorization", "Bearer "+viewerTok)
	dlResp, _ := http.DefaultClient.Do(dlReq)
	_ = dlResp.Body.Close()
	if dlResp.StatusCode != http.StatusForbidden {
		t.Fatalf("SECURITY FAILURE: viewer SFTP download should be 403, got %d", dlResp.StatusCode)
	}

	// SFTP 删除：策略禁止 -> 必须返回 403！
	if c, _, _ := doJSON("DELETE", "/api/v1/ssh/sftp/"+sessUID+"/remove?path="+filepath.Join(sftpDir, "rbac.txt"), viewerTok, nil); c != http.StatusForbidden {
		t.Fatalf("SECURITY FAILURE: viewer SFTP delete should be 403, got %d", c)
	}
	_ = wsConn.Close()

	// ==================== 4. 弱 SSH 公钥拒绝 + 强 Ed25519 公钥免密登录 :2222 网关 ====================
	// 生成弱 1024-bit RSA 公钥 -> 必须被 400 拒绝
	weakRSA, _ := rsa.GenerateKey(rand.Reader, 1024)
	weakPub, _ := ssh.NewPublicKey(&weakRSA.PublicKey)
	if c, _, _ := doJSON("POST", "/api/v1/profile/ssh-keys", viewerTok, map[string]string{
		"name": "weak-rsa", "public_key": string(ssh.MarshalAuthorizedKey(weakPub)),
	}); c != http.StatusBadRequest {
		t.Fatalf("SECURITY FAILURE: weak 1024-bit RSA key should be rejected (400), got %d", c)
	}

	// 生成强 Ed25519 密钥对并绑定给 viewer -> 免密直连 :2222 网关
	edPub, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	sshPub, _ := ssh.NewPublicKey(edPub)
	signer, _ := ssh.NewSignerFromKey(edPriv)
	code, _, keyRes := doJSON("POST", "/api/v1/profile/ssh-keys", viewerTok, map[string]string{
		"name": "viewer-ed25519", "public_key": string(ssh.MarshalAuthorizedKey(sshPub)),
	})
	if code != http.StatusCreated {
		t.Fatalf("bind strong ed25519 key failed: %d %v", code, keyRes)
	}

	gwCli, err := ssh.Dial("tcp", gwAddr, &ssh.ClientConfig{
		User:            fmt.Sprintf("viewer#%d", assetID),
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	})
	if err != nil {
		t.Fatalf("pubkey auth to :2222 gateway failed: %v", err)
	}
	gwSess, _ := gwCli.NewSession()
	_ = gwSess.RequestPty("xterm-256color", 24, 80, ssh.TerminalModes{})
	gwIn, _ := gwSess.StdinPipe()
	gwOut, _ := gwSess.StdoutPipe()
	if err := gwSess.Shell(); err != nil {
		t.Fatalf("gateway pubkey shell failed: %v", err)
	}
	var outBuf bytes.Buffer
	doneRead := make(chan struct{})
	go func() {
		defer close(doneRead)
		b := make([]byte, 1024)
		for {
			n, rErr := gwOut.Read(b)
			if n > 0 {
				outBuf.Write(b[:n])
				if strings.Contains(outBuf.String(), "MOCK_OUT:pubkey_ok") {
					return
				}
			}
			if rErr != nil {
				return
			}
		}
	}()
	time.Sleep(300 * time.Millisecond)
	_, _ = gwIn.Write([]byte("pubkey_ok\r"))
	select {
	case <-doneRead:
	case <-time.After(4 * time.Second):
		t.Fatalf("gateway pubkey session did not echo command; out=%q", outBuf.String())
	}
	_ = gwSess.Close()
	_ = gwCli.Close()

	// ==================== 5. OIDC 单点登录端到端 + CSRF 防护 + 一次性交换码防重放 ====================
	var oidcSrv *httptest.Server
	oidcSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]string{
				"issuer":                 oidcSrv.URL,
				"authorization_endpoint": oidcSrv.URL + "/authorize",
				"token_endpoint":         oidcSrv.URL + "/token",
				"userinfo_endpoint":      oidcSrv.URL + "/userinfo",
			})
		case "/token":
			_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "mock-oidc-access-tok"})
		case "/userinfo":
			if r.Header.Get("Authorization") != "Bearer mock-oidc-access-tok" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"preferred_username": "oidc-alice",
				"name":               "Alice SSO",
				"groups":             []string{"secops-admins"},
			})
		}
	}))
	defer oidcSrv.Close()

	code, rawCfg, _ := doJSON("PUT", "/api/v1/auth/security-settings", adminTok, map[string]any{
		"oidc": map[string]any{
			"enabled":           true,
			"provider_name":     "MockCorp OIDC",
			"issuer_url":        oidcSrv.URL,
			"client_id":         "ebpf-client",
			"client_secret":     "SUPER_SECRET_OIDC_VALUE",
			"username_claim":    "preferred_username",
			"display_claim":     "name",
			"admin_group_claim": "groups",
			"admin_group_value": "secops-admins",
		},
	})
	if code != 200 || strings.Contains(rawCfg, "SUPER_SECRET_OIDC_VALUE") {
		t.Fatalf("save oidc settings failed or leaked secret: %d %s", code, rawCfg)
	}

	// CSRF 攻击测试：伪造 state 回调必须被拒绝
	forgedResp, _ := noRedirectCli.Get(httpSrv.URL + "/api/v1/auth/oidc/callback?state=forged-csrf-state&code=xyz")
	_ = forgedResp.Body.Close()
	if !strings.Contains(forgedResp.Header.Get("Location"), "sso_error=") {
		t.Fatalf("SECURITY FAILURE: forged OIDC state was not rejected: %s", forgedResp.Header.Get("Location"))
	}

	// 正常 OIDC 授权流
	code, _, initOIDC := doJSON("GET", "/api/v1/auth/oidc/login?mode=json", "", nil)
	if code != 200 || initOIDC["state"] == "" {
		t.Fatalf("oidc login init failed: %d %v", code, initOIDC)
	}
	validState := initOIDC["state"].(string)

	cbResp, err := noRedirectCli.Get(httpSrv.URL + "/api/v1/auth/oidc/callback?state=" + url.QueryEscape(validState) + "&code=valid-code")
	if err != nil {
		t.Fatalf("oidc callback: %v", err)
	}
	_ = cbResp.Body.Close()
	loc := cbResp.Header.Get("Location")
	parsedLoc, _ := url.Parse(loc)
	ssoCode := parsedLoc.Query().Get("sso_code")
	if ssoCode == "" {
		t.Fatalf("expected sso_code redirect, got Location=%q", loc)
	}

	// 一次性交换 JWT 并校验角色自动映射为 admin
	code, _, exch := doJSON("POST", "/api/v1/auth/sso/exchange", "", map[string]string{"code": ssoCode})
	if code != 200 || exch["token"] == "" || exch["user"].(map[string]any)["role"] != "admin" {
		t.Fatalf("oidc sso exchange failed: %d %v", code, exch)
	}
	// 重放 sso_code 必须被拒绝
	if c, _, _ := doJSON("POST", "/api/v1/auth/sso/exchange", "", map[string]string{"code": ssoCode}); c != http.StatusUnauthorized {
		t.Fatalf("SECURITY FAILURE: reused sso_code was accepted (%d)", c)
	}
}
