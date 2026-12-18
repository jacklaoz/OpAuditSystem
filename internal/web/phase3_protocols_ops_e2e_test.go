package web_test

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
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

	"op-audit/internal/protocols"
	"op-audit/internal/store"
	"op-audit/internal/web"

	"github.com/gorilla/websocket"
	"golang.org/x/crypto/ssh"
)

// mockExecRotatableSSH 支持 exec 命令、chpasswd 动态改密与公钥轮换测试的模拟 SSH 目标机
type mockExecRotatableSSH struct {
	addr     string
	port     int
	mu       sync.Mutex
	curPass  string
	execLog  []string
	ln       net.Listener
}

func startMockExecRotatableSSH(t *testing.T, user, initPass string) *mockExecRotatableSSH {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(priv)
	srv := &mockExecRotatableSSH{addr: "127.0.0.1", curPass: initPass}
	cfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			srv.mu.Lock()
			ok := c.User() == user && string(pass) == srv.curPass
			srv.mu.Unlock()
			if ok {
				return &ssh.Permissions{}, nil
			}
			return nil, fmt.Errorf("bad credentials")
		},
	}
	cfg.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock exec ssh: %v", err)
	}
	srv.ln = ln
	srv.port = ln.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(raw net.Conn) {
				defer raw.Close()
				_, chans, reqs, err := ssh.NewServerConn(raw, cfg)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for newCh := range chans {
					if newCh.ChannelType() != "session" {
						_ = newCh.Reject(ssh.UnknownChannelType, "no")
						continue
					}
					ch, chReqs, err := newCh.Accept()
					if err != nil {
						continue
					}
					go func(ch ssh.Channel, in <-chan *ssh.Request) {
						defer ch.Close()
						for req := range in {
							if req.Type == "exec" && len(req.Payload) >= 4 {
								cmdLen := binary.BigEndian.Uint32(req.Payload[:4])
								cmd := string(req.Payload[4 : 4+cmdLen])
								_ = req.Reply(true, nil)
								srv.mu.Lock()
								srv.execLog = append(srv.execLog, cmd)
								srv.mu.Unlock()

								exitStatus := uint32(0)
								if cmd == "chpasswd" {
									stdinBytes, _ := io.ReadAll(ch)
									line := strings.TrimSpace(string(stdinBytes))
									if parts := strings.SplitN(line, ":", 2); len(parts) == 2 && parts[0] == user && parts[1] != "" {
										srv.mu.Lock()
										srv.curPass = parts[1]
										srv.mu.Unlock()
									} else {
										exitStatus = 1
									}
								} else {
									_, _ = fmt.Fprintf(ch, "EXEC_OK:%s\n", cmd)
								}
								var statusPayload [4]byte
								binary.BigEndian.PutUint32(statusPayload[:], exitStatus)
								_, _ = ch.SendRequest("exit-status", false, statusPayload[:])
								return
							}
							_ = req.Reply(false, nil)
						}
					}(ch, chReqs)
				}
			}(c)
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return srv
}

func startMockRedisServer(t *testing.T, wantPass string) (int, func() []string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock redis: %v", err)
	}
	var mu sync.Mutex
	var cmds []string
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				for {
					line, err := br.ReadString('\n')
					if err != nil {
						return
					}
					if !strings.HasPrefix(line, "*") {
						continue
					}
					n := 0
					_, _ = fmt.Sscanf(strings.TrimSpace(line[1:]), "%d", &n)
					args := make([]string, 0, n)
					for i := 0; i < n; i++ {
						_, _ = br.ReadString('\n') // $len
						val, _ := br.ReadString('\n')
						args = append(args, strings.TrimRight(val, "\r\n"))
					}
					if len(args) == 0 {
						continue
					}
					mu.Lock()
					cmds = append(cmds, strings.Join(args, " "))
					mu.Unlock()
					switch strings.ToUpper(args[0]) {
					case "AUTH":
						if len(args) >= 2 && args[1] == wantPass {
							_, _ = conn.Write([]byte("+OK\r\n"))
						} else {
							_, _ = conn.Write([]byte("-ERR invalid password\r\n"))
						}
					case "GET":
						_, _ = conn.Write([]byte("$14\r\nredis_val_2026\r\n"))
					default:
						_, _ = conn.Write([]byte("+OK\r\n"))
					}
				}
			}(c)
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return ln.Addr().(*net.TCPAddr).Port, func() []string {
		mu.Lock()
		defer mu.Unlock()
		cp := make([]string, len(cmds))
		copy(cp, cmds)
		return cp
	}
}

func startMockGuacdServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock guacd: %v", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				_, op, args, err := protocols.ReadGuacInstruction(br)
				if err != nil || op != "select" || len(args) == 0 || args[0] != "rdp" {
					return
				}
				_, _ = io.WriteString(conn, protocols.EncodeGuacInstruction("args", "hostname", "port", "username", "password"))
				for {
					_, iop, _, rErr := protocols.ReadGuacInstruction(br)
					if rErr != nil {
						return
					}
					if iop == "connect" {
						break
					}
				}
				_, _ = io.WriteString(conn, protocols.EncodeGuacInstruction("ready", "$mock-rdp-conn-1"))
				_, _ = io.WriteString(conn, protocols.EncodeGuacInstruction("size", "0", "1280", "800"))
				// 等待客户端关闭
				buf := make([]byte, 256)
				for {
					if _, rErr := conn.Read(buf); rErr != nil {
						return
					}
				}
			}(c)
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return ln.Addr().String()
}

func TestPhase3MultiProtocolBatchAndCredRotationE2E(t *testing.T) {
	dir := t.TempDir()
	recordsDir := filepath.Join(dir, "records")
	_ = os.MkdirAll(recordsDir, 0750)
	rulesPath := filepath.Join(dir, "rules.yaml")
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
	_ = os.WriteFile(rulesPath, []byte(sampleRules), 0640)

	st, err := store.Open(filepath.Join(dir, "phase3.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()
	_, _ = st.EnsureDefaultUsers("Admin@123456", "Viewer@123456")

	mockGuacdAddr := startMockGuacdServer(t)

	webSrv := web.NewServer(web.ServerOptions{
		Store:      st,
		RulesPath:  rulesPath,
		RecordsDir: recordsDir,
		JWTSecret:  "phase3-e2e-jwt-secret-0123456789abcdef",
		GuacdAddr:  mockGuacdAddr,
	})
	defer webSrv.Close()

	httpSrv := httptest.NewServer(webSrv.Engine())
	defer httpSrv.Close()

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

	_, _, aLogin := doJSON("POST", "/api/v1/auth/login", "", map[string]string{"username": "admin", "password": "Admin@123456"})
	adminTok := aLogin["token"].(string)
	_, _, vLogin := doJSON("POST", "/api/v1/auth/login", "", map[string]string{"username": "viewer", "password": "Viewer@123456"})
	viewerTok := vLogin["token"].(string)

	// ==================== 1. SQL & Redis 高危防火墙 + 真实 Redis 协议审计 E2E ====================
	for _, sqlCase := range []string{
		"DROP DATABASE prod_core",
		"SELECT 1; /* bypass */ DROP TABLE users",
		"DELETE FROM orders;",
		"UPDATE users SET role='admin'",
		"SELECT 'pwn' INTO OUTFILE '/tmp/x'",
	} {
		ev := protocols.EvaluateDBStatement("mysql", sqlCase)
		if ev.Action != store.SSHCmdActionBlock {
			t.Fatalf("SECURITY FAILURE: dangerous SQL %q was not blocked (got %+v)", sqlCase, ev)
		}
	}

	redisPort, redisLog := startMockRedisServer(t, "RedisSecret!2026")
	code, rawDB, dbCreated := doJSON("POST", "/api/v1/db/assets", adminTok, map[string]any{
		"name": "prod-redis-01", "engine": "redis", "host": "127.0.0.1", "port": redisPort,
		"password": "RedisSecret!2026", "allow_viewer": false, "block_dangerous": true,
	})
	if code != http.StatusCreated || strings.Contains(rawDB, "RedisSecret!2026") {
		t.Fatalf("create redis asset failed or leaked secret: %d %s", code, rawDB)
	}
	dbID := uint(dbCreated["asset"].(map[string]any)["id"].(float64))

	// viewer 未授权必须被 403 拒绝
	if c, _, _ := doJSON("POST", fmt.Sprintf("/api/v1/db/assets/%d/execute", dbID), viewerTok, map[string]string{"statement": "GET k"}); c != http.StatusForbidden {
		t.Fatalf("expected unauthorized viewer db execute 403, got %d", c)
	}

	// admin 执行安全 Redis GET -> 200 返回真实值
	code, rawExec, _ := doJSON("POST", fmt.Sprintf("/api/v1/db/assets/%d/execute", dbID), adminTok, map[string]string{"statement": "GET mykey"})
	if code != 200 || !strings.Contains(rawExec, "redis_val_2026") {
		t.Fatalf("redis GET failed: %d %s", code, rawExec)
	}

	// admin 执行高危 FLUSHALL -> 必须 403 阻断，且 mock Redis 绝不可收到 FLUSHALL！
	code, _, blockDB := doJSON("POST", fmt.Sprintf("/api/v1/db/assets/%d/execute", dbID), adminTok, map[string]string{"statement": "FLUSHALL"})
	if code != http.StatusForbidden || blockDB["matched_rule"] != "DB-REDIS-FLUSH" {
		t.Fatalf("expected FLUSHALL blocked with 403, got %d %v", code, blockDB)
	}
	for _, cmd := range redisLog() {
		if strings.Contains(strings.ToUpper(cmd), "FLUSHALL") {
			t.Fatalf("SECURITY FAILURE: FLUSHALL reached Redis server!")
		}
	}

	// ==================== 2. K8s Pod Exec 终端录像 + 高危拦截 E2E ====================
	upgrader := websocket.Upgrader{Subprotocols: []string{"v4.channel.k8s.io"}, CheckOrigin: func(r *http.Request) bool { return true }}
	var k8sMu sync.Mutex
	var k8sReceived string
	mockK8s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/namespaces":
			_ = json.NewEncoder(w).Encode(map[string]any{"items": []map[string]any{{"metadata": map[string]string{"name": "default"}}}})
		case "/api/v1/namespaces/default/pods":
			_ = json.NewEncoder(w).Encode(map[string]any{"items": []map[string]any{{
				"metadata": map[string]string{"name": "web-pod-0", "namespace": "default"},
				"spec":     map[string]any{"nodeName": "node-1", "containers": []map[string]string{{"name": "app"}}},
				"status":   map[string]string{"phase": "Running", "podIP": "10.244.0.9"},
			}}})
		case "/api/v1/namespaces/default/pods/web-pod-0/exec":
			ws, err := upgrader.Upgrade(w, r, nil)
			if err != nil {
				return
			}
			defer ws.Close()
			_ = ws.WriteMessage(websocket.BinaryMessage, append([]byte{1}, []byte("root@web-pod-0:/# ")...))
			for {
				_, data, err := ws.ReadMessage()
				if err != nil {
					return
				}
				if len(data) > 1 && data[0] == 0 {
					in := string(data[1:])
					k8sMu.Lock()
					k8sReceived += in
					k8sMu.Unlock()
					_ = ws.WriteMessage(websocket.BinaryMessage, append([]byte{1}, []byte("K8S_OUT:"+in)...))
				}
			}
		}
	}))
	defer mockK8s.Close()

	mockKC := fmt.Sprintf("apiVersion: v1\nkind: Config\ncurrent-context: dev\nclusters:\n- name: dev\n  cluster:\n    server: %s\ncontexts:\n- name: dev\n  context:\n    cluster: dev\n    user: dev\nusers:\n- name: dev\n  user:\n    token: mock-k8s-token\n", mockK8s.URL)
	code, rawK8s, k8sRes := doJSON("POST", "/api/v1/k8s/clusters", adminTok, map[string]any{
		"name": "mock-k8s-cluster", "kubeconfig": mockKC, "default_namespace": "default", "block_dangerous": true,
	})
	if code != http.StatusCreated || strings.Contains(rawK8s, "mock-k8s-token") {
		t.Fatalf("create k8s cluster failed or leaked token: %d %s", code, rawK8s)
	}
	clID := uint(k8sRes["cluster"].(map[string]any)["id"].(float64))

	code, _, podsRes := doJSON("GET", fmt.Sprintf("/api/v1/k8s/clusters/%d/pods?namespace=default", clID), adminTok, nil)
	if code != 200 || len(podsRes["items"].([]any)) != 1 {
		t.Fatalf("list k8s pods failed: %d %v", code, podsRes)
	}
	code, _, k8sTk := doJSON("POST", "/api/v1/k8s/tickets", adminTok, map[string]any{
		"cluster_id": clID, "namespace": "default", "pod": "web-pod-0", "container": "app",
	})
	if code != 200 {
		t.Fatalf("issue k8s ticket failed: %d", code)
	}
	k8sWS, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(httpSrv.URL, "http")+"/api/v1/k8s/ws?ticket="+k8sTk["ticket"].(string), nil)
	if err != nil {
		t.Fatalf("dial k8s ws: %v", err)
	}
	_ = k8sWS.WriteJSON(map[string]any{"type": "input", "data": "rm -rf /data\r"})
	gotK8sBlock := false
	_ = k8sWS.SetReadDeadline(time.Now().Add(4 * time.Second))
	for !gotK8sBlock {
		_, raw, err := k8sWS.ReadMessage()
		if err != nil {
			t.Fatalf("read k8s ws: %v", err)
		}
		if strings.Contains(string(raw), "K8S BASTION BLOCKED") {
			gotK8sBlock = true
		}
	}
	_ = k8sWS.Close()
	k8sMu.Lock()
	if strings.Contains(k8sReceived, "rm -rf /data\r") {
		t.Fatalf("SECURITY FAILURE: blocked command回车 leaked to K8s pod!")
	}
	k8sMu.Unlock()

	// ==================== 3. Windows RDP (guacd 方案 A) 协议握手与 .guac.gz 录屏 E2E ====================
	code, _, deskCreated := doJSON("POST", "/api/v1/desktop/assets", adminTok, map[string]any{
		"name": "win-prod-01", "protocol": "rdp", "host": "10.0.0.88", "port": 3389,
		"username": "Administrator", "password": "WinPass!2026", "allow_viewer": false,
	})
	if code != http.StatusCreated {
		t.Fatalf("create rdp desktop asset failed: %d %v", code, deskCreated)
	}
	deskID := uint(deskCreated["asset"].(map[string]any)["id"].(float64))
	code, _, dTk := doJSON("POST", "/api/v1/desktop/tickets", adminTok, map[string]any{"asset_id": deskID, "width": 1280, "height": 800})
	if code != 200 {
		t.Fatalf("create desktop ticket failed: %d", code)
	}
	deskWS, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(httpSrv.URL, "http")+"/api/v1/desktop/ws?ticket="+dTk["ticket"].(string), nil)
	if err != nil {
		t.Fatalf("dial desktop ws: %v", err)
	}
	_ = deskWS.SetReadDeadline(time.Now().Add(4 * time.Second))
	_, frame1, err := deskWS.ReadMessage()
	if err != nil || !strings.Contains(string(frame1), "ready") {
		t.Fatalf("expected guacd ready instruction, got %q err=%v", string(frame1), err)
	}
	_, frame2, _ := deskWS.ReadMessage()
	if !strings.Contains(string(frame2), "1280") {
		t.Fatalf("expected guacd size instruction, got %q", string(frame2))
	}
	_ = deskWS.Close()
	time.Sleep(250 * time.Millisecond)

	code, _, dSessList := doJSON("GET", "/api/v1/desktop/sessions", adminTok, nil)
	if code != 200 || len(dSessList["items"].([]any)) == 0 {
		t.Fatalf("expected desktop session recorded, got %d %v", code, dSessList)
	}
	dSessID := uint(dSessList["items"].([]any)[0].(map[string]any)["id"].(float64))
	recReq, _ := http.NewRequest("GET", fmt.Sprintf("%s/api/v1/desktop/sessions/%d/recording", httpSrv.URL, dSessID), nil)
	recReq.Header.Set("Authorization", "Bearer "+adminTok)
	recResp, err := http.DefaultClient.Do(recReq)
	if err != nil {
		t.Fatalf("get desktop recording: %v", err)
	}
	gz, err := gzip.NewReader(recResp.Body)
	if err != nil {
		t.Fatalf("gzip open desktop recording: %v", err)
	}
	recPlain, _ := io.ReadAll(gz)
	_ = gz.Close()
	_ = recResp.Body.Close()
	if !strings.Contains(string(recPlain), "ready") {
		t.Fatalf("expected .guac.gz recording to contain guacd frames, got %q", string(recPlain))
	}

	// ==================== 4. 批量运维高危熔断 + 正常执行 + 资产自动改密原子轮换 E2E ====================
	rotSSH := startMockExecRotatableSSH(t, "ops", "InitialPass!2026")
	code, _, sshAssetRes := doJSON("POST", "/api/v1/ssh/assets", adminTok, map[string]any{
		"name": "batch-rot-node", "host": rotSSH.addr, "port": rotSSH.port,
		"username": "ops", "auth_type": "password", "secret": "InitialPass!2026",
		"block_dangerous": true,
	})
	if code != http.StatusCreated {
		t.Fatalf("create ssh asset for batch/rotate failed: %d", code)
	}
	sshAssetID := uint(sshAssetRes["asset"].(map[string]any)["id"].(float64))

	// 4.1 批量运维高危熔断：含 rm -rf /data 必须返回 403 且绝不下发
	code, _, blkBatch := doJSON("POST", "/api/v1/ops/batch?sync=1", adminTok, map[string]any{
		"name": "bad-batch", "job_type": "script", "content": "echo step1\nrm -rf /data\n", "asset_ids": []uint{sshAssetID},
	})
	if code != http.StatusForbidden || blkBatch["blocked"] != true {
		t.Fatalf("SECURITY FAILURE: dangerous batch script was not blocked (%d %v)", code, blkBatch)
	}

	// 4.2 安全批量执行 -> 成功并采集 stdout
	code, rawBatch, _ := doJSON("POST", "/api/v1/ops/batch?sync=1", adminTok, map[string]any{
		"name": "safe-check", "job_type": "command", "content": "echo batch_hello_2026", "asset_ids": []uint{sshAssetID},
	})
	if code != 200 || !strings.Contains(rawBatch, "EXEC_OK:echo batch_hello_2026") {
		t.Fatalf("safe batch execution failed: %d %s", code, rawBatch)
	}

	// 4.3 资产自动改密轮换（远端 chpasswd + 新密码二次校验 + 原子更新密文库）
	code, _, rotRes := doJSON("POST", fmt.Sprintf("/api/v1/ssh/assets/%d/rotate", sshAssetID), adminTok, map[string]string{
		"rotation_type": "password",
	})
	if code != 200 || rotRes["ok"] != true {
		t.Fatalf("credential rotation failed: %d %v", code, rotRes)
	}
	rotSSH.mu.Lock()
	rotatedPass := rotSSH.curPass
	rotSSH.mu.Unlock()
	if rotatedPass == "InitialPass!2026" || len(rotatedPass) < 16 {
		t.Fatalf("expected password on remote host to be rotated to strong password, got %q", rotatedPass)
	}
	// 用后台新加密落库的凭证再次测试连通性必须通过
	code, _, testAfterRot := doJSON("POST", fmt.Sprintf("/api/v1/ssh/assets/%d/test", sshAssetID), adminTok, map[string]any{})
	if code != 200 || testAfterRot["ok"] != true {
		t.Fatalf("expected SSH asset test after rotation to succeed with new DB credential, got %d %v", code, testAfterRot)
	}
}
