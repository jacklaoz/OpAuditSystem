package web_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"op-audit/internal/agentclient"
	"op-audit/internal/rules"
	"op-audit/internal/store"
	"op-audit/internal/web"

	"github.com/gorilla/websocket"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

// mockSSHSFTPServer 支持交互式 Shell + 标准 SFTP Subsystem 的测试目标 SSH 服务
type mockSSHSFTPServer struct {
	addr         string
	port         int
	ln           net.Listener
	mu           sync.Mutex
	executedCmds []string
}

func startMockSSHSFTPServer(t *testing.T, wantUser, wantPass string) *mockSSHSFTPServer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("gen ed25519 key: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("ssh signer: %v", err)
	}
	cfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if c.User() == wantUser && string(pass) == wantPass {
				return &ssh.Permissions{}, nil
			}
			return nil, fmt.Errorf("invalid credentials")
		},
	}
	cfg.AddHostKey(signer)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock ssh+sftp: %v", err)
	}
	tcpAddr := ln.Addr().(*net.TCPAddr)
	srv := &mockSSHSFTPServer{
		addr: "127.0.0.1",
		port: tcpAddr.Port,
		ln:   ln,
	}

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go srv.handleConn(conn, cfg)
		}
	}()

	t.Cleanup(func() { _ = ln.Close() })
	return srv
}

func (m *mockSSHSFTPServer) handleConn(raw net.Conn, cfg *ssh.ServerConfig) {
	defer raw.Close()
	_, chans, reqs, err := ssh.NewServerConn(raw, cfg)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(reqs)

	for newCh := range chans {
		if newCh.ChannelType() != "session" {
			_ = newCh.Reject(ssh.UnknownChannelType, "unsupported")
			continue
		}
		ch, requests, err := newCh.Accept()
		if err != nil {
			continue
		}
		go func(ch ssh.Channel, in <-chan *ssh.Request) {
			for req := range in {
				switch req.Type {
				case "pty-req", "window-change":
					_ = req.Reply(true, nil)
				case "shell":
					_ = req.Reply(true, nil)
					_, _ = ch.Write([]byte("ops@mock-sftp:~$ "))
					go m.runShell(ch)
				case "subsystem":
					if len(req.Payload) >= 4 && string(req.Payload[4:]) == "sftp" {
						_ = req.Reply(true, nil)
						go func() {
							defer ch.Close()
							sftpSrv, err := sftp.NewServer(ch)
							if err != nil {
								return
							}
							_ = sftpSrv.Serve()
						}()
					} else {
						_ = req.Reply(false, nil)
					}
				default:
					_ = req.Reply(false, nil)
				}
			}
		}(ch, requests)
	}
}

func (m *mockSSHSFTPServer) runShell(ch ssh.Channel) {
	defer ch.Close()
	buf := make([]byte, 1024)
	var line bytes.Buffer
	for {
		n, err := ch.Read(buf)
		if n > 0 {
			for _, b := range buf[:n] {
				switch b {
				case 0x03:
					line.Reset()
					_, _ = ch.Write([]byte("^C\r\nops@mock-sftp:~$ "))
				case '\r', '\n':
					cmd := strings.TrimSpace(line.String())
					line.Reset()
					if cmd != "" {
						m.mu.Lock()
						m.executedCmds = append(m.executedCmds, cmd)
						m.mu.Unlock()
						_, _ = ch.Write([]byte(fmt.Sprintf("\r\nMOCK_OUT:%s\r\nops@mock-sftp:~$ ", cmd)))
					} else {
						_, _ = ch.Write([]byte("\r\nops@mock-sftp:~$ "))
					}
				default:
					line.WriteByte(b)
					_, _ = ch.Write([]byte{b})
				}
			}
		}
		if err != nil {
			return
		}
	}
}

func (m *mockSSHSFTPServer) Executed() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]string, len(m.executedCmds))
	copy(out, m.executedCmds)
	return out
}

func TestSFTPGatewayTunnelAndWebhookE2E(t *testing.T) {
	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "audit.db")
	rulesPath := filepath.Join(tmpDir, "rules.yaml")
	recordsDir := filepath.Join(tmpDir, "records")
	sftpWorkDir := filepath.Join(tmpDir, "sftp-work")
	_ = os.MkdirAll(recordsDir, 0750)
	_ = os.MkdirAll(sftpWorkDir, 0750)

	const sampleRules = `version: "3.0"
recording:
  enabled: true
command_rules:
  - id: "RULE-RM-002"
    name: "禁止递归删除核心目录"
    enabled: true
    binary: "rm"
    require_recursive_flag: true
    action: "KILL"
    severity: "HIGH"
    targets:
      - path: "/data"
        match_mode: "prefix"
`
	if err := os.WriteFile(rulesPath, []byte(sampleRules), 0640); err != nil {
		t.Fatalf("write rules: %v", err)
	}

	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()
	if _, err := st.EnsureDefaultUsers("Admin@123456", "Viewer@123456"); err != nil {
		t.Fatalf("seed users: %v", err)
	}
	if _, err := st.EnsureInitialPolicy([]byte(sampleRules)); err != nil {
		t.Fatalf("seed policy: %v", err)
	}
	enrollTok, err := st.GetOrCreateEnrollToken("")
	if err != nil {
		t.Fatalf("enroll token: %v", err)
	}

	// 启动带原生 SSH 代理网关 (127.0.0.1:0) 的中央 Web 服务端
	webSrv := web.NewServer(web.ServerOptions{
		Store:          st,
		RulesPath:      rulesPath,
		RecordsDir:     recordsDir,
		JWTSecret:      "unit-test-features-secret-0123456789",
		SSHGatewayAddr: "127.0.0.1:0",
	})
	defer webSrv.Close()

	gwAddr := webSrv.SSHGatewayAddr()
	if gwAddr == "" {
		t.Fatalf("expected native SSH gateway to be listening")
	}

	httpSrv := httptest.NewServer(webSrv.Engine())
	defer httpSrv.Close()

	mockSSH := startMockSSHSFTPServer(t, "ops", "MockPass!2026")

	// 本地模拟 Webhook 接收器（捕获飞书与通用 Webhook 推送）
	type receivedHook struct {
		Path   string
		Header http.Header
		Body   string
	}
	var hookMu sync.Mutex
	var hooks []receivedHook
	hookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		hookMu.Lock()
		hooks = append(hooks, receivedHook{
			Path:   r.URL.Path,
			Header: r.Header.Clone(),
			Body:   string(body),
		})
		hookMu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"code":0,"errcode":0,"msg":"ok"}`))
	}))
	defer hookSrv.Close()

	doJSON := func(method, path, token string, body any) (int, map[string]any) {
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
			t.Fatalf("%s %s failed: %v", method, path, err)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}

	// 登录 admin
	code, loginResp := doJSON("POST", "/api/v1/auth/login", "", map[string]string{
		"username": "admin", "password": "Admin@123456",
	})
	if code != 200 {
		t.Fatalf("admin login failed: %d %v", code, loginResp)
	}
	adminTok := loginResp["token"].(string)

	// ==================== 1. 告警渠道 (飞书 + 通用 Webhook) 与水印配置验证 ====================
	code, ch1 := doJSON("POST", "/api/v1/notify/channels", adminTok, map[string]any{
		"name":         "飞书安全群",
		"type":         "feishu",
		"webhook_url":  hookSrv.URL + "/feishu",
		"secret":       "feishu-sign-secret",
		"enabled":      true,
		"min_severity": "HIGH",
		"event_types":  "BLOCKED,ALERT",
	})
	if code != http.StatusCreated {
		t.Fatalf("create feishu channel failed: %d %v", code, ch1)
	}
	feishuID := uint(ch1["channel"].(map[string]any)["id"].(float64))

	code, ch2 := doJSON("POST", "/api/v1/notify/channels", adminTok, map[string]any{
		"name":         "SIEM Webhook",
		"type":         "webhook",
		"webhook_url":  hookSrv.URL + "/siem",
		"secret":       "siem-hmac-secret",
		"enabled":      true,
		"min_severity": "HIGH",
		"event_types":  "BLOCKED,ALERT",
	})
	if code != http.StatusCreated {
		t.Fatalf("create webhook channel failed: %d %v", code, ch2)
	}
	webhookID := uint(ch2["channel"].(map[string]any)["id"].(float64))

	// 测试飞书和通用 Webhook 即时推送 + 签名校验
	code, test1 := doJSON("POST", fmt.Sprintf("/api/v1/notify/channels/%d/test", feishuID), adminTok, nil)
	if code != 200 || test1["ok"] != true {
		t.Fatalf("feishu test failed: %d %v", code, test1)
	}
	code, test2 := doJSON("POST", fmt.Sprintf("/api/v1/notify/channels/%d/test", webhookID), adminTok, nil)
	if code != 200 || test2["ok"] != true {
		t.Fatalf("webhook test failed: %d %v", code, test2)
	}

	hookMu.Lock()
	var gotFeishuTest, gotWebhookTest bool
	for _, h := range hooks {
		if h.Path == "/feishu" && strings.Contains(h.Body, `"msg_type":"interactive"`) && strings.Contains(h.Body, `"sign"`) {
			gotFeishuTest = true
		}
		if h.Path == "/siem" && strings.HasPrefix(h.Header.Get("X-Audit-Signature"), "sha256=") {
			gotWebhookTest = true
		}
	}
	hooks = nil // 清空测试推送，后续检验真实阻断事件异步推送
	hookMu.Unlock()
	if !gotFeishuTest || !gotWebhookTest {
		t.Fatalf("expected signed feishu & webhook test payloads, got feishu=%v webhook=%v", gotFeishuTest, gotWebhookTest)
	}

	// 水印设置更新与持久化校验
	code, wmResp := doJSON("PUT", "/api/v1/ssh/settings", adminTok, map[string]any{
		"watermark_enabled": true,
		"watermark_text":    "Acme SecOps Confidential",
	})
	if code != 200 || wmResp["settings"].(map[string]any)["watermark_text"] != "Acme SecOps Confidential" {
		t.Fatalf("update watermark settings failed: %d %v", code, wmResp)
	}

	// ==================== 2. Agent 出站反向 SSH 隧道 (NAT 穿透) 端到端验证 ====================
	agentSpool := filepath.Join(tmpDir, "agent-spool")
	agentRulesCache := filepath.Join(tmpDir, "agent-rules.yaml")
	agentCli, err := agentclient.New(agentclient.Options{
		ServerURL:        httpSrv.URL,
		EnrollToken:      enrollTok,
		AgentID:          "nat-agent-01",
		GroupName:        "intranet",
		SpoolDir:         agentSpool,
		RulesCachePath:   agentRulesCache,
		KeepLocalRecords: true,
		HeartbeatSec:     1,
		StatusProvider:   func() agentclient.RuntimeSnapshot { return agentclient.RuntimeSnapshot{} },
		OnApplyRules:     func(cfg *rules.RuleConfig) error { return nil },
	})
	if err != nil {
		t.Fatalf("new agentclient: %v", err)
	}
	agentCli.Start()
	defer agentCli.Close()

	// 等待 Agent 主动建连反向隧道上线
	tunnelOnline := false
	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		_, sResp := doJSON("GET", "/api/v1/ssh/settings", adminTok, nil)
		if rawList, ok := sResp["online_tunnels"].([]any); ok {
			for _, it := range rawList {
				if it == "nat-agent-01" {
					tunnelOnline = true
					break
				}
			}
		}
		if tunnelOnline {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !tunnelOnline {
		t.Fatalf("expected agent nat-agent-01 reverse tunnel to come online")
	}

	// 创建一条「启用 Agent 反向隧道」的资产：特意填写 127.0.0.2（mockSSH 仅监听 127.0.0.1，直连必报 ECONNREFUSED），
	// 只有经 Agent 反向隧道并在 Agent 本地回退 127.0.0.1:<mockSSH.port> 才能连通！
	code, createTunnelAsset := doJSON("POST", "/api/v1/ssh/assets", adminTok, map[string]any{
		"name":             "intranet-nat-node",
		"host":             "127.0.0.2",
		"port":             mockSSH.port,
		"group_name":       "intranet",
		"agent_id":         "nat-agent-01",
		"use_agent_tunnel": true,
		"username":         "ops",
		"auth_type":        "password",
		"secret":           "MockPass!2026",
		"allow_viewer":     true,
		"block_dangerous":  true,
	})
	if code != http.StatusCreated {
		t.Fatalf("create tunnel ssh asset failed: %d %v", code, createTunnelAsset)
	}
	tunnelAssetObj := createTunnelAsset["asset"].(map[string]any)
	assetID := uint(tunnelAssetObj["id"].(float64))

	// 验证资产清单回传 tunnel_online=true
	code, listResp := doJSON("GET", "/api/v1/ssh/assets", adminTok, nil)
	if code != 200 || listResp["items"].([]any)[0].(map[string]any)["tunnel_online"] != true {
		t.Fatalf("expected tunnel_online=true on asset list, got %d %v", code, listResp)
	}

	// 验证资产连通性测试经 Agent 反向隧道真实穿透成功！
	code, testAssetResp := doJSON("POST", fmt.Sprintf("/api/v1/ssh/assets/%d/test", assetID), adminTok, map[string]any{})
	if code != 200 || testAssetResp["ok"] != true {
		t.Fatalf("expected SSH asset test over Agent reverse tunnel to succeed, got %d %v", code, testAssetResp)
	}

	// ==================== 3. WebSSH + SFTP 文件管理器 + 敏感路径阻断 + 审计导出 ====================
	code, tkResp := doJSON("POST", "/api/v1/ssh/tickets", adminTok, map[string]any{
		"asset_id": assetID, "cols": 100, "rows": 30,
	})
	if code != 200 || tkResp["ticket"] == "" {
		t.Fatalf("issue webssh ticket failed: %d %v", code, tkResp)
	}
	wsURL := "ws" + strings.TrimPrefix(httpSrv.URL, "http") + "/api/v1/ssh/ws?ticket=" + tkResp["ticket"].(string)
	wsConn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("dial webssh ws over agent tunnel: %v", err)
	}
	defer wsConn.Close()

	var sessionUID string
	_ = wsConn.SetReadDeadline(time.Now().Add(8 * time.Second))
	for sessionUID == "" {
		_, raw, err := wsConn.ReadMessage()
		if err != nil {
			t.Fatalf("read webssh meta failed: %v", err)
		}
		var m map[string]any
		if json.Unmarshal(raw, &m) == nil && m["type"] == "meta" {
			sessionUID, _ = m["session_uid"].(string)
		}
	}
	if sessionUID == "" {
		t.Fatalf("failed to obtain session_uid for SFTP test")
	}

	// 3.1 SFTP mkdir
	subDir := filepath.Join(sftpWorkDir, "release")
	code, mkResp := doJSON("POST", "/api/v1/ssh/sftp/"+sessionUID+"/mkdir", adminTok, map[string]string{
		"path": subDir,
	})
	if code != 200 || mkResp["ok"] != true {
		t.Fatalf("sftp mkdir failed: %d %v", code, mkResp)
	}

	// 3.2 SFTP multipart upload + SHA-256 核验
	filePayload := []byte("hello-sftp-audit-payload-2026\n")
	wantSum := sha256.Sum256(filePayload)
	wantHex := hex.EncodeToString(wantSum[:])

	var mpBuf bytes.Buffer
	mpWriter := multipart.NewWriter(&mpBuf)
	_ = mpWriter.WriteField("dir", subDir)
	part, err := mpWriter.CreateFormFile("file", "deploy.txt")
	if err != nil {
		t.Fatalf("create multipart file: %v", err)
	}
	_, _ = part.Write(filePayload)
	_ = mpWriter.Close()

	upReq, _ := http.NewRequest("POST", httpSrv.URL+"/api/v1/ssh/sftp/"+sessionUID+"/upload?dir="+subDir, &mpBuf)
	upReq.Header.Set("Authorization", "Bearer "+adminTok)
	upReq.Header.Set("Content-Type", mpWriter.FormDataContentType())
	upResp, err := http.DefaultClient.Do(upReq)
	if err != nil {
		t.Fatalf("sftp upload request failed: %v", err)
	}
	var upJSON map[string]any
	_ = json.NewDecoder(upResp.Body).Decode(&upJSON)
	_ = upResp.Body.Close()
	if upResp.StatusCode != 200 || upJSON["sha256"] != wantHex {
		t.Fatalf("expected sftp upload 200 with sha256 %s, got %d %v", wantHex, upResp.StatusCode, upJSON)
	}

	// 3.3 SFTP list
	code, listSFTP := doJSON("GET", "/api/v1/ssh/sftp/"+sessionUID+"/list?path="+subDir, adminTok, nil)
	if code != 200 || len(listSFTP["items"].([]any)) != 1 {
		t.Fatalf("expected 1 file in sftp list, got %d %v", code, listSFTP)
	}

	// 3.4 SFTP download 字节逐位核验
	dlReq, _ := http.NewRequest("GET", httpSrv.URL+"/api/v1/ssh/sftp/"+sessionUID+"/download?path="+filepath.Join(subDir, "deploy.txt"), nil)
	dlReq.Header.Set("Authorization", "Bearer "+adminTok)
	dlResp, err := http.DefaultClient.Do(dlReq)
	if err != nil {
		t.Fatalf("sftp download failed: %v", err)
	}
	dlBytes, _ := io.ReadAll(dlResp.Body)
	_ = dlResp.Body.Close()
	if dlResp.StatusCode != 200 || !bytes.Equal(dlBytes, filePayload) {
		t.Fatalf("sftp download mismatch: status=%d got=%q", dlResp.StatusCode, string(dlBytes))
	}

	// 3.5 SFTP rename
	code, renResp := doJSON("POST", "/api/v1/ssh/sftp/"+sessionUID+"/rename", adminTok, map[string]string{
		"old_path": filepath.Join(subDir, "deploy.txt"),
		"new_path": filepath.Join(subDir, "deploy-v2.txt"),
	})
	if code != 200 || renResp["ok"] != true {
		t.Fatalf("sftp rename failed: %d %v", code, renResp)
	}

	// 3.6 SFTP 敏感系统路径 (/etc/shadow) 删除必须被 403 阻断并记录 blocked 审计 + 触发实时告警
	code, blockSFTP := doJSON("DELETE", "/api/v1/ssh/sftp/"+sessionUID+"/remove?path=/etc/shadow", adminTok, nil)
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 blocking SFTP delete /etc/shadow, got %d %v", code, blockSFTP)
	}

	// 验证 SFTP 文件审计列表 & CSV 导出
	code, fileAudit := doJSON("GET", "/api/v1/ssh/files?status=blocked", adminTok, nil)
	if code != 200 || int(fileAudit["total"].(float64)) < 1 {
		t.Fatalf("expected blocked SFTP file log, got %d %v", code, fileAudit)
	}
	csvReq, _ := http.NewRequest("GET", httpSrv.URL+"/api/v1/ssh/files/export", nil)
	csvReq.Header.Set("Authorization", "Bearer "+adminTok)
	csvResp, err := http.DefaultClient.Do(csvReq)
	if err != nil {
		t.Fatalf("export ssh files csv: %v", err)
	}
	csvBody, _ := io.ReadAll(csvResp.Body)
	_ = csvResp.Body.Close()
	csvStr := string(csvBody)
	if csvResp.StatusCode != 200 || !strings.Contains(csvStr, "UPLOAD") || !strings.Contains(csvStr, "/etc/shadow") || !strings.Contains(csvStr, "blocked") {
		t.Fatalf("unexpected SFTP CSV export (%d): %s", csvResp.StatusCode, csvStr)
	}
	_ = wsConn.Close()

	// ==================== 4. 原生 SSH 代理网关 (:2222) 端到端验证（直达模式 + 交互选单模式） ====================
	// 4.1 直达模式：ssh admin#<assetID>@gateway
	gwDirectCli, err := ssh.Dial("tcp", gwAddr, &ssh.ClientConfig{
		User:            fmt.Sprintf("admin#%d", assetID),
		Auth:            []ssh.AuthMethod{ssh.Password("Admin@123456")},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	})
	if err != nil {
		t.Fatalf("dial native ssh gateway (direct): %v", err)
	}
	directSess, err := gwDirectCli.NewSession()
	if err != nil {
		t.Fatalf("new gateway direct session: %v", err)
	}
	if err := directSess.RequestPty("xterm-256color", 30, 100, ssh.TerminalModes{}); err != nil {
		t.Fatalf("gateway request pty: %v", err)
	}
	stdinDirect, err := directSess.StdinPipe()
	if err != nil {
		t.Fatalf("stdin pipe: %v", err)
	}
	stdoutDirect, err := directSess.StdoutPipe()
	if err != nil {
		t.Fatalf("stdout pipe: %v", err)
	}
	if err := directSess.Shell(); err != nil {
		t.Fatalf("gateway direct shell: %v", err)
	}

	var directOutBuf bytes.Buffer
	var directOutMu sync.Mutex
	go func() {
		b := make([]byte, 2048)
		for {
			n, err := stdoutDirect.Read(b)
			if n > 0 {
				directOutMu.Lock()
				directOutBuf.Write(b[:n])
				directOutMu.Unlock()
			}
			if err != nil {
				return
			}
		}
	}()
	waitDirectContains := func(sub string, timeout time.Duration) bool {
		dl := time.Now().Add(timeout)
		for time.Now().Before(dl) {
			directOutMu.Lock()
			ok := strings.Contains(directOutBuf.String(), sub)
			directOutMu.Unlock()
			if ok {
				return true
			}
			time.Sleep(50 * time.Millisecond)
		}
		return false
	}

	if !waitDirectContains("ops@mock-sftp:~$", 5*time.Second) {
		t.Fatalf("gateway direct did not reach remote prompt; output=%q", directOutBuf.String())
	}
	_, _ = stdinDirect.Write([]byte("whoami\r"))
	if !waitDirectContains("MOCK_OUT:whoami", 5*time.Second) {
		t.Fatalf("gateway direct whoami failed; output=%q", directOutBuf.String())
	}
	// 输入高危命令 -> 必须在网关层拦截，不能落到目标机
	_, _ = stdinDirect.Write([]byte("rm -rf /data\r"))
	if !waitDirectContains("WEBSSH BASTION BLOCKED", 5*time.Second) {
		t.Fatalf("gateway direct did not block rm -rf /data; output=%q", directOutBuf.String())
	}
	_ = directSess.Close()
	_ = gwDirectCli.Close()

	// 4.2 交互选单模式：ssh admin@gateway -> 输入 "1\r" 选中资产 -> 执行 id
	gwMenuCli, err := ssh.Dial("tcp", gwAddr, &ssh.ClientConfig{
		User:            "admin",
		Auth:            []ssh.AuthMethod{ssh.Password("Admin@123456")},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	})
	if err != nil {
		t.Fatalf("dial native ssh gateway (menu): %v", err)
	}
	menuSess, err := gwMenuCli.NewSession()
	if err != nil {
		t.Fatalf("new gateway menu session: %v", err)
	}
	_ = menuSess.RequestPty("xterm-256color", 30, 100, ssh.TerminalModes{})
	stdinMenu, _ := menuSess.StdinPipe()
	stdoutMenu, _ := menuSess.StdoutPipe()
	if err := menuSess.Shell(); err != nil {
		t.Fatalf("gateway menu shell: %v", err)
	}
	var menuOutBuf bytes.Buffer
	var menuOutMu sync.Mutex
	go func() {
		b := make([]byte, 2048)
		for {
			n, err := stdoutMenu.Read(b)
			if n > 0 {
				menuOutMu.Lock()
				menuOutBuf.Write(b[:n])
				menuOutMu.Unlock()
			}
			if err != nil {
				return
			}
		}
	}()
	waitMenuContains := func(sub string, timeout time.Duration) bool {
		dl := time.Now().Add(timeout)
		for time.Now().Before(dl) {
			menuOutMu.Lock()
			ok := strings.Contains(menuOutBuf.String(), sub)
			menuOutMu.Unlock()
			if ok {
				return true
			}
			time.Sleep(50 * time.Millisecond)
		}
		return false
	}

	if !waitMenuContains("intranet-nat-node", 5*time.Second) {
		t.Fatalf("gateway interactive menu did not list asset; output=%q", menuOutBuf.String())
	}
	_, _ = stdinMenu.Write([]byte("1\r"))
	if !waitMenuContains("ops@mock-sftp:~$", 5*time.Second) {
		t.Fatalf("gateway interactive pick 1 did not connect; output=%q", menuOutBuf.String())
	}
	_, _ = stdinMenu.Write([]byte("id\r"))
	if !waitMenuContains("MOCK_OUT:id", 5*time.Second) {
		t.Fatalf("gateway interactive id failed; output=%q", menuOutBuf.String())
	}
	_ = menuSess.Close()
	_ = gwMenuCli.Close()

	// 核验远端 SSH 服务器从未收到被拦截的 rm -rf /data
	for _, cmd := range mockSSH.Executed() {
		if strings.Contains(cmd, "rm -rf /data") {
			t.Fatalf("dangerous command leaked through native SSH gateway: %q", cmd)
		}
	}

	// ==================== 5. 核验异步告警分发器自动推送了 SFTP/Gateway 真实阻断告警 ====================
	var gotRealFeishu, gotRealWebhook bool
	hookDeadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(hookDeadline) {
		hookMu.Lock()
		for _, h := range hooks {
			if h.Path == "/feishu" && (strings.Contains(h.Body, "RULE-RM-002") || strings.Contains(h.Body, "SFTP-PROTECT-001")) {
				gotRealFeishu = true
			}
			if h.Path == "/siem" && (strings.Contains(h.Body, "RULE-RM-002") || strings.Contains(h.Body, "SFTP-PROTECT-001")) {
				gotRealWebhook = true
			}
		}
		hookMu.Unlock()
		if gotRealFeishu && gotRealWebhook {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !gotRealFeishu || !gotRealWebhook {
		t.Fatalf("expected real-time blocked alerts delivered to feishu & webhook, got feishu=%v webhook=%v", gotRealFeishu, gotRealWebhook)
	}

	// 核验网关会话录像与命令审计全部落盘入库
	time.Sleep(300 * time.Millisecond)
	code, cmdsResp := doJSON("GET", "/api/v1/ssh/commands?action=BLOCK", adminTok, nil)
	if code != 200 || int(cmdsResp["total"].(float64)) < 1 {
		t.Fatalf("expected BLOCK command recorded from native SSH gateway, got %d %v", code, cmdsResp)
	}
	code, statsResp := doJSON("GET", "/api/v1/ssh/stats", adminTok, nil)
	if code != 200 {
		t.Fatalf("get ssh stats failed: %d %v", code, statsResp)
	}
	statsObj := statsResp["stats"].(map[string]any)
	if int(statsObj["total_sessions"].(float64)) < 3 || int(statsObj["file_ops_count"].(float64)) < 4 {
		t.Fatalf("expected >=3 ssh sessions and >=4 sftp file logs in stats, got %v", statsObj)
	}
}
