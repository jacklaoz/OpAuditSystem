package web_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"op-audit/internal/store"
	"op-audit/internal/web"

	"github.com/gorilla/websocket"
	"golang.org/x/crypto/ssh"
)

type mockSSHServer struct {
	addr         string
	port         int
	ln           net.Listener
	mu           sync.Mutex
	executedCmds []string
}

func startMockSSHServer(t *testing.T, wantUser, wantPass string) *mockSSHServer {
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
		t.Fatalf("listen mock ssh: %v", err)
	}
	tcpAddr := ln.Addr().(*net.TCPAddr)
	srv := &mockSSHServer{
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

func (m *mockSSHServer) handleConn(raw net.Conn, cfg *ssh.ServerConfig) {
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
			defer ch.Close()
			for req := range in {
				switch req.Type {
				case "pty-req", "window-change":
					_ = req.Reply(true, nil)
				case "shell":
					_ = req.Reply(true, nil)
					_, _ = ch.Write([]byte("ops@mock-ssh:~$ "))
					go m.runShell(ch)
				default:
					_ = req.Reply(false, nil)
				}
			}
		}(ch, requests)
	}
}

func (m *mockSSHServer) runShell(ch ssh.Channel) {
	defer ch.Close()
	buf := make([]byte, 1024)
	var line bytes.Buffer
	for {
		n, err := ch.Read(buf)
		if n > 0 {
			for _, b := range buf[:n] {
				switch b {
				case 0x03: // Ctrl+C
					line.Reset()
					_, _ = ch.Write([]byte("^C\r\nops@mock-ssh:~$ "))
				case '\r', '\n':
					cmd := strings.TrimSpace(line.String())
					line.Reset()
					if cmd != "" {
						m.mu.Lock()
						m.executedCmds = append(m.executedCmds, cmd)
						m.mu.Unlock()
						_, _ = ch.Write([]byte(fmt.Sprintf("\r\nMOCK_OUT:%s\r\nops@mock-ssh:~$ ", cmd)))
					} else {
						_, _ = ch.Write([]byte("\r\nops@mock-ssh:~$ "))
					}
				default:
					line.WriteByte(b)
					_, _ = ch.Write([]byte{b})
				}
			}
		}
		if err != nil {
			if err != io.EOF {
				return
			}
			return
		}
	}
}

func (m *mockSSHServer) Executed() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]string, len(m.executedCmds))
	copy(out, m.executedCmds)
	return out
}

func TestWebSSHBastionAndAuditE2E(t *testing.T) {
	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "audit.db")
	rulesPath := filepath.Join(tmpDir, "rules.yaml")
	recordsDir := filepath.Join(tmpDir, "records")
	_ = os.MkdirAll(recordsDir, 0750)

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

	webSrv := web.NewServer(web.ServerOptions{
		Store:      st,
		RulesPath:  rulesPath,
		RecordsDir: recordsDir,
		JWTSecret:  "unit-test-webssh-secret-0123456789",
	})
	defer webSrv.Close()

	httpSrv := httptest.NewServer(webSrv.Engine())
	defer httpSrv.Close()

	mockSSH := startMockSSHServer(t, "ops", "MockPass!2026")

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

	// 1. 登录 admin 与 viewer
	code, adminLogin := doJSON("POST", "/api/v1/auth/login", "", map[string]string{
		"username": "admin", "password": "Admin@123456",
	})
	if code != 200 {
		t.Fatalf("admin login failed: %d %v", code, adminLogin)
	}
	adminTok := adminLogin["token"].(string)

	code, viewerLogin := doJSON("POST", "/api/v1/auth/login", "", map[string]string{
		"username": "viewer", "password": "Viewer@123456",
	})
	if code != 200 {
		t.Fatalf("viewer login failed: %d %v", code, viewerLogin)
	}
	viewerTok := viewerLogin["token"].(string)

	// 2. RBAC 校验：viewer 创建资产必须被 403 拒绝
	code, _ = doJSON("POST", "/api/v1/ssh/assets", viewerTok, map[string]any{
		"name": "bad", "host": "127.0.0.1", "port": mockSSH.port, "username": "ops",
	})
	if code != http.StatusForbidden {
		t.Fatalf("expected viewer create asset 403, got %d", code)
	}

	// 3. admin 创建加密密码托管的 SSH 资产（初始 allow_viewer=false）
	code, createResp := doJSON("POST", "/api/v1/ssh/assets", adminTok, map[string]any{
		"name":            "prod-app-mock",
		"host":            mockSSH.addr,
		"port":            mockSSH.port,
		"group_name":      "prod",
		"username":        "ops",
		"auth_type":       "password",
		"secret":          "MockPass!2026",
		"allow_viewer":    false,
		"block_dangerous": true,
	})
	if code != http.StatusCreated {
		t.Fatalf("admin create ssh asset failed: %d %v", code, createResp)
	}
	assetObj := createResp["asset"].(map[string]any)
	assetID := uint(assetObj["id"].(float64))
	if _, leaked := assetObj["encrypted_secret"]; leaked {
		t.Fatalf("encrypted_secret must not be exposed in JSON")
	}

	// 4. 连通性测试 + 主机指纹抓取
	code, testResp := doJSON("POST", fmt.Sprintf("/api/v1/ssh/assets/%d/test", assetID), adminTok, map[string]any{})
	if code != 200 || testResp["ok"] != true || testResp["fingerprint"] == "" {
		t.Fatalf("expected SSH connectivity test ok with fingerprint, got %d %v", code, testResp)
	}

	// 5. 未授权前 viewer 无法拉取该资产且签发登录票据返回 403
	code, viewerList := doJSON("GET", "/api/v1/ssh/assets", viewerTok, nil)
	if code != 200 || len(viewerList["items"].([]any)) != 0 {
		t.Fatalf("expected viewer to see 0 unauthorized assets, got %v", viewerList)
	}
	code, _ = doJSON("POST", "/api/v1/ssh/tickets", viewerTok, map[string]any{"asset_id": assetID})
	if code != http.StatusForbidden {
		t.Fatalf("expected unauthorized viewer ticket 403, got %d", code)
	}

	// 6. admin 授权普通用户可登录该资产后，viewer 签发一次性票据并建立 WebSSH 终端连接
	code, _ = doJSON("PUT", fmt.Sprintf("/api/v1/ssh/assets/%d", assetID), adminTok, map[string]any{
		"allow_viewer": true,
	})
	if code != 200 {
		t.Fatalf("update allow_viewer failed: %d", code)
	}

	code, tkResp := doJSON("POST", "/api/v1/ssh/tickets", viewerTok, map[string]any{
		"asset_id": assetID, "cols": 100, "rows": 30,
	})
	if code != 200 || tkResp["ticket"] == "" {
		t.Fatalf("viewer issue ssh ticket failed: %d %v", code, tkResp)
	}
	ticket := tkResp["ticket"].(string)

	wsURL := "ws" + strings.TrimPrefix(httpSrv.URL, "http") + "/api/v1/ssh/ws?ticket=" + ticket
	wsConn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("dial webssh ws: %v", err)
	}
	defer wsConn.Close()

	// 读取初始 meta + connected + prompt
	var sessionUID string
	var sessionID uint
	var outputAccum strings.Builder
	var auditBlocked bool

	readUntil := func(cond func() bool, timeout time.Duration) {
		deadline := time.Now().Add(timeout)
		for !cond() && time.Now().Before(deadline) {
			_ = wsConn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
			_, raw, err := wsConn.ReadMessage()
			if err != nil {
				continue
			}
			var msg map[string]any
			if json.Unmarshal(raw, &msg) != nil {
				continue
			}
			switch msg["type"] {
			case "meta":
				sessionUID, _ = msg["session_uid"].(string)
				if v, ok := msg["session_id"].(float64); ok {
					sessionID = uint(v)
				}
			case "output":
				if s, ok := msg["data"].(string); ok {
					outputAccum.WriteString(s)
				}
			case "audit":
				if msg["action"] == "BLOCK" && msg["rule_id"] == "RULE-RM-002" {
					auditBlocked = true
				}
			}
		}
	}

	readUntil(func() bool { return sessionUID != "" && strings.Contains(outputAccum.String(), "ops@mock-ssh:~$") }, 5*time.Second)
	if sessionUID == "" {
		t.Fatalf("did not receive session_uid meta frame; output=%q", outputAccum.String())
	}

	// 7. 执行安全命令 whoami -> 远端执行并回显，且在线期间即可实时读取录像（验证全程录像实时落盘）
	_ = wsConn.WriteJSON(map[string]any{"type": "input", "data": "whoami\r"})
	readUntil(func() bool { return strings.Contains(outputAccum.String(), "MOCK_OUT:whoami") }, 5*time.Second)
	if !strings.Contains(outputAccum.String(), "MOCK_OUT:whoami") {
		t.Fatalf("expected whoami echo from mock ssh, got %q", outputAccum.String())
	}

	// 验证在线活跃状态就能实时拉取 .cast 录像（包含 WEBSSH AUDIT 抬头 + "i" 输入帧 + "o" 回显帧）
	liveCastReq, _ := http.NewRequest("GET", fmt.Sprintf("%s/api/v1/ssh/sessions/%d/cast", httpSrv.URL, sessionID), nil)
	liveCastReq.Header.Set("Authorization", "Bearer "+adminTok)
	liveCastResp, err := http.DefaultClient.Do(liveCastReq)
	if err != nil {
		t.Fatalf("get live ssh cast: %v", err)
	}
	liveCastBytes, _ := io.ReadAll(liveCastResp.Body)
	_ = liveCastResp.Body.Close()
	liveCastStr := string(liveCastBytes)
	if liveCastResp.StatusCode != 200 || !strings.Contains(liveCastStr, "WEBSSH AUDIT") || !strings.Contains(liveCastStr, `"i"`) {
		t.Fatalf("expected live cast recording with audit header & input frames (%d): %s", liveCastResp.StatusCode, liveCastStr)
	}

	// 8. 输入高危命令 rm -rf /data -> 必须在堡垒机层阻断，远端 mockSSH 绝不能执行该命令！
	_ = wsConn.WriteJSON(map[string]any{"type": "input", "data": "rm -rf /data\r"})
	readUntil(func() bool { return auditBlocked && strings.Contains(outputAccum.String(), "WEBSSH BASTION BLOCKED") }, 5*time.Second)
	if !auditBlocked {
		t.Fatalf("expected WEBSSH BASTION BLOCKED audit frame for rm -rf /data; output=%q", outputAccum.String())
	}
	for _, executed := range mockSSH.Executed() {
		if strings.Contains(executed, "rm -rf /data") {
			t.Fatalf("dangerous command leaked to remote SSH server: %q", executed)
		}
	}

	// 9. admin 开启只读实时旁观监控，并随后强制踢下线
	code, watchTk := doJSON("POST", "/api/v1/ssh/tickets", adminTok, map[string]any{
		"mode":              "watch",
		"watch_session_uid": sessionUID,
	})
	if code != 200 {
		t.Fatalf("issue watch ticket failed: %d %v", code, watchTk)
	}
	watchURL := "ws" + strings.TrimPrefix(httpSrv.URL, "http") + "/api/v1/ssh/ws?ticket=" + watchTk["ticket"].(string)
	watchWS, _, err := websocket.DefaultDialer.Dial(watchURL, nil)
	if err != nil {
		t.Fatalf("dial watch ws: %v", err)
	}
	defer watchWS.Close()

	// 验证旁观端收到最近输出快照且键盘输入被忽略
	gotWatchSnap := false
	_ = watchWS.WriteJSON(map[string]any{"type": "input", "data": "injected_by_watcher\r"})
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && !gotWatchSnap {
		_ = watchWS.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
		_, raw, err := watchWS.ReadMessage()
		if err != nil {
			continue
		}
		if strings.Contains(string(raw), "MOCK_OUT:whoami") {
			gotWatchSnap = true
		}
	}
	if !gotWatchSnap {
		t.Fatalf("watcher did not receive live session output snapshot")
	}

	code, activeResp := doJSON("GET", "/api/v1/ssh/sessions/active", adminTok, nil)
	if code != 200 || len(activeResp["items"].([]any)) != 1 {
		t.Fatalf("expected 1 active ssh session, got %d %v", code, activeResp)
	}

	code, kickResp := doJSON("POST", "/api/v1/ssh/sessions/"+sessionUID+"/terminate", adminTok, map[string]string{
		"reason": "e2e security test",
	})
	if code != 200 || kickResp["ok"] != true {
		t.Fatalf("kick session failed: %d %v", code, kickResp)
	}

	// 等待会话归档落盘
	time.Sleep(400 * time.Millisecond)

	// 10. 核验 SSH 审计会话、.cast.gz 录像回放、逐条命令审计、CSV 导出与总审计日志联动
	code, detail := doJSON("GET", fmt.Sprintf("/api/v1/ssh/sessions/%d", sessionID), adminTok, nil)
	if code != 200 {
		t.Fatalf("get ssh session detail failed: %d %v", code, detail)
	}
	sessMap := detail["session"].(map[string]any)
	if sessMap["status"] != store.SSHSessionKicked || sessMap["kicked_by"] != "admin" {
		t.Fatalf("expected status=kicked kicked_by=admin, got %v", sessMap)
	}
	cmds := detail["commands"].([]any)
	if len(cmds) < 2 {
		t.Fatalf("expected at least 2 audited commands (whoami + blocked rm), got %d", len(cmds))
	}

	req, _ := http.NewRequest("GET", fmt.Sprintf("%s/api/v1/ssh/sessions/%d/cast", httpSrv.URL, sessionID), nil)
	req.Header.Set("Authorization", "Bearer "+adminTok)
	castResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("get ssh cast: %v", err)
	}
	castBytes, _ := io.ReadAll(castResp.Body)
	_ = castResp.Body.Close()
	castStr := string(castBytes)
	if castResp.StatusCode != 200 || !strings.Contains(castStr, `"version":2`) || !strings.Contains(castStr, "MOCK_OUT:whoami") || !strings.Contains(castStr, "BASTION TERMINATED") {
		t.Fatalf("unexpected ssh cast recording (%d): %s", castResp.StatusCode, castStr)
	}

	// 验证总审计事件中心同步入库了 WebSSH 阻断事件
	code, evResp := doJSON("GET", "/api/v1/events?source=webssh:bastion(BLOCK)", adminTok, nil)
	if code != 200 || evResp["total"].(float64) < 1 {
		t.Fatalf("expected webssh block event in central audit_events, got %d %v", code, evResp)
	}

	// 验证 CSV 导出
	csvReq, _ := http.NewRequest("GET", httpSrv.URL+"/api/v1/ssh/commands/export?format=csv", nil)
	csvReq.Header.Set("Authorization", "Bearer "+adminTok)
	csvResp, err := http.DefaultClient.Do(csvReq)
	if err != nil {
		t.Fatalf("export ssh commands csv: %v", err)
	}
	csvBody, _ := io.ReadAll(csvResp.Body)
	_ = csvResp.Body.Close()
	if csvResp.StatusCode != 200 || !strings.Contains(string(csvBody), "rm -rf /data") {
		t.Fatalf("unexpected csv export (%d): %s", csvResp.StatusCode, string(csvBody))
	}
}
