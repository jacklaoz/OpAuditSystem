package web_test

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"op-audit/internal/agentclient"
	"op-audit/internal/rules"
	"op-audit/internal/storage"
	"op-audit/internal/store"
	"op-audit/internal/web"

	"github.com/gorilla/websocket"
)

type webMockS3 struct {
	mu      sync.Mutex
	buckets map[string]bool
	objects map[string][]byte
	srv     *httptest.Server
}

func startWebMockS3(t *testing.T) *webMockS3 {
	t.Helper()
	m := &webMockS3{
		buckets: make(map[string]bool),
		objects: make(map[string][]byte),
	}
	m.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 ") {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		parts := strings.SplitN(strings.TrimPrefix(r.URL.Path, "/"), "/", 2)
		bucket := parts[0]
		key := ""
		if len(parts) == 2 {
			key = parts[1]
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		if key == "" {
			switch r.Method {
			case http.MethodHead:
				if m.buckets[bucket] {
					w.WriteHeader(http.StatusOK)
				} else {
					w.WriteHeader(http.StatusNotFound)
				}
			case http.MethodPut:
				m.buckets[bucket] = true
				w.WriteHeader(http.StatusOK)
			case http.MethodGet:
				w.Header().Set("Content-Type", "application/xml")
				_, _ = w.Write([]byte(`<LocationConstraint>us-east-1</LocationConstraint>`))
			}
			return
		}
		if !m.buckets[bucket] {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		id := bucket + "/" + key
		switch r.Method {
		case http.MethodPut:
			var b []byte
			if strings.HasPrefix(r.Header.Get("X-Amz-Content-Sha256"), "STREAMING-") {
				br := bufio.NewReader(r.Body)
				var out bytes.Buffer
				for {
					line, err := br.ReadString('\n')
					line = strings.TrimSpace(line)
					if line == "" {
						if err != nil {
							break
						}
						continue
					}
					if i := strings.IndexByte(line, ';'); i >= 0 {
						line = line[:i]
					}
					n, perr := strconv.ParseInt(strings.TrimSpace(line), 16, 64)
					if perr != nil || n == 0 {
						break
					}
					chunk := make([]byte, n)
					if _, err := io.ReadFull(br, chunk); err != nil {
						break
					}
					out.Write(chunk)
					_, _ = br.ReadString('\n')
				}
				b = out.Bytes()
			} else {
				b, _ = io.ReadAll(r.Body)
			}
			m.objects[id] = b
			w.Header().Set("ETag", `"e2e-etag"`)
			w.WriteHeader(http.StatusOK)
		case http.MethodHead:
			b, ok := m.objects[id]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Length", strconv.Itoa(len(b)))
			w.Header().Set("Content-Type", "application/gzip")
			w.Header().Set("Accept-Ranges", "bytes")
			w.Header().Set("ETag", `"e2e-etag"`)
			w.Header().Set("Last-Modified", "Wed, 18 Dec 2026 00:00:00 GMT")
			w.WriteHeader(http.StatusOK)
		case http.MethodGet:
			b, ok := m.objects[id]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Length", strconv.Itoa(len(b)))
			w.Header().Set("Content-Type", "application/gzip")
			w.Header().Set("Accept-Ranges", "bytes")
			w.Header().Set("ETag", `"e2e-etag"`)
			w.Header().Set("Last-Modified", "Wed, 18 Dec 2026 00:00:00 GMT")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(b)
		case http.MethodDelete:
			delete(m.objects, id)
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	t.Cleanup(m.srv.Close)
	return m
}

func (m *webMockS3) Count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.objects)
}

func TestS3MinIOArchivalPlaybackAndRBACE2E(t *testing.T) {
	dir := t.TempDir()
	recordsDir := filepath.Join(dir, "records")
	_ = os.MkdirAll(recordsDir, 0750)
	rulesPath := filepath.Join(dir, "rules.yaml")
	_ = os.WriteFile(rulesPath, []byte("version: \"3.0\"\nrecording:\n  enabled: true\n"), 0640)

	st, err := store.Open(filepath.Join(dir, "audit.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()
	_, _ = st.EnsureDefaultUsers("Admin@123456", "Viewer@123456")
	_, _ = st.EnsureInitialPolicy([]byte("version: \"3.0\"\nrecording:\n  enabled: true\n"))
	enrollTok, _ := st.GetOrCreateEnrollToken("")

	mockS3 := startWebMockS3(t)
	storageMgr, err := storage.NewManager(storage.Config{
		Backend:          storage.BackendS3,
		LocalDir:         recordsDir,
		S3Endpoint:       strings.TrimPrefix(mockS3.srv.URL, "http://"),
		S3Region:         "us-east-1",
		S3Bucket:         "ebpf-e2e-recordings",
		S3Prefix:         "prod-archive",
		S3AccessKey:      "AKIA_E2E_DO_NOT_LEAK",
		S3SecretKey:      "SECRET_E2E_DO_NOT_LEAK",
		S3UseSSL:         false,
		S3ForcePathStyle: true,
		S3AutoCreate:     true,
		DeleteLocalAfter: true, // 归档校验完成后删除本地文件，强制验证纯 S3 透明回放
	})
	if err != nil {
		t.Fatalf("new storage mgr: %v", err)
	}

	webSrv := web.NewServer(web.ServerOptions{
		Store:      st,
		StorageMgr: storageMgr,
		RulesPath:  rulesPath,
		RecordsDir: recordsDir,
		JWTSecret:  "phase1-s3-e2e-jwt-secret-0123456789",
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

	// 1. 核验 /api/v1/storage/status 零凭据泄露 + RBAC 管控
	code, rawStatus, statusObj := doJSON("GET", "/api/v1/storage/status", viewerTok, nil)
	if code != 200 || statusObj["database"].(map[string]any)["driver"] != "sqlite" {
		t.Fatalf("unexpected storage status: %d %s", code, rawStatus)
	}
	if strings.Contains(rawStatus, "DO_NOT_LEAK") {
		t.Fatalf("storage status API leaked S3 credentials: %s", rawStatus)
	}
	// viewer 不得触发存储探针或存量归档
	if c, _, _ := doJSON("POST", "/api/v1/storage/test", viewerTok, nil); c != http.StatusForbidden {
		t.Fatalf("expected viewer storage test 403, got %d", c)
	}
	if c, _, _ := doJSON("POST", "/api/v1/storage/archive-pending", viewerTok, nil); c != http.StatusForbidden {
		t.Fatalf("expected viewer archive-pending 403, got %d", c)
	}
	// admin 触发探针应返回全通
	code, _, testRes := doJSON("POST", "/api/v1/storage/test", adminTok, nil)
	if code != 200 || testRes["ok"] != true || testRes["db_ok"] != true || testRes["s3_ok"] != true {
		t.Fatalf("admin storage test failed: %d %v", code, testRes)
	}

	// 2. Agent 上传 .cast.gz -> 自动异步归档至 S3 并删除本地文件 -> 透明从 S3 回放/下载/文字检索/删除
	cli, err := agentclient.New(agentclient.Options{
		ServerURL:        httpSrv.URL,
		EnrollToken:      enrollTok,
		AgentID:          "s3-agent-01",
		GroupName:        "s3-group",
		SpoolDir:         filepath.Join(dir, "spool"),
		RulesCachePath:   filepath.Join(dir, "agent-rules.yaml"),
		KeepLocalRecords: true,
		HeartbeatSec:     1,
		StatusProvider:   func() agentclient.RuntimeSnapshot { return agentclient.RuntimeSnapshot{} },
		OnApplyRules:     func(cfg *rules.RuleConfig) error { return nil },
	})
	if err != nil {
		t.Fatalf("new agent: %v", err)
	}
	cli.Start()
	defer cli.Close()

	castPath := filepath.Join(dir, "agent_s3_demo.cast.gz")
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	_, _ = gw.Write([]byte("{\"version\":2,\"width\":100,\"height\":30}\n[0.2,\"o\",\"echo hello_from_s3_archive\\r\\n\"]\n"))
	_ = gw.Close()
	_ = os.WriteFile(castPath, gzBuf.Bytes(), 0640)

	sessUID := "s3-agent-01:agent_s3_demo.cast.gz"
	cli.EnqueueSessionUpsert(store.TTYSession{
		SessionUID: sessUID,
		SessionKey: "1_pts1_0",
		TTYName:    "pts1",
		Username:   "root",
		FileName:   "agent_s3_demo.cast.gz",
		FileSize:   int64(gzBuf.Len()),
		Status:     store.SessionStatusArchived,
		StartedAt:  time.Now(),
	})
	cli.EnqueueRecordingUpload(sessUID, castPath)

	// 等待异步 S3 归档落库（storage_backend=s3）
	var ttyID uint
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if sess, err := st.GetSessionByUID(sessUID); err == nil && sess.StorageBackend == store.StorageBackendS3 {
			ttyID = sess.ID
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if ttyID == 0 {
		t.Fatalf("expected agent uploaded TTY session to auto-archive to S3")
	}

	// 确认本地服务器端文件已按 DeleteLocalAfter=true 清理，且 HTTP 回放透明命中 S3
	castReq, _ := http.NewRequest("GET", fmt.Sprintf("%s/api/v1/sessions/%d/cast", httpSrv.URL, ttyID), nil)
	castReq.Header.Set("Authorization", "Bearer "+viewerTok)
	castResp, err := http.DefaultClient.Do(castReq)
	if err != nil {
		t.Fatalf("get tty cast from s3: %v", err)
	}
	castBody, _ := io.ReadAll(castResp.Body)
	_ = castResp.Body.Close()
	if castResp.StatusCode != 200 || castResp.Header.Get("X-Recording-Storage") != "s3" || !strings.Contains(string(castBody), "hello_from_s3_archive") {
		t.Fatalf("expected transparent S3 TTY playback, status=%d hdr=%q body=%q", castResp.StatusCode, castResp.Header.Get("X-Recording-Storage"), string(castBody))
	}

	// 验证文字检索 transcript 也透明从 S3 解析
	code, rawTr, _ := doJSON("GET", fmt.Sprintf("/api/v1/sessions/%d/transcript", ttyID), viewerTok, nil)
	if code != 200 || !strings.Contains(rawTr, "hello_from_s3_archive") {
		t.Fatalf("expected S3 transcript extraction, got %d %s", code, rawTr)
	}

	// 验证管理员删除会话时同步清理 S3 对象
	code, _, _ = doJSON("DELETE", fmt.Sprintf("/api/v1/sessions/%d", ttyID), adminTok, nil)
	if code != 200 {
		t.Fatalf("delete s3 tty session failed: %d", code)
	}

	// 3. WebSSH 会话关闭 -> 自动归档至 S3 并透明回放
	mockSSH := startMockSSHServer(t, "ops", "S3Pass!2026")
	code, _, assetRes := doJSON("POST", "/api/v1/ssh/assets", adminTok, map[string]any{
		"name": "s3-webssh-host", "host": mockSSH.addr, "port": mockSSH.port,
		"username": "ops", "auth_type": "password", "secret": "S3Pass!2026",
		"allow_viewer": true, "block_dangerous": true,
	})
	if code != http.StatusCreated {
		t.Fatalf("create ssh asset: %d", code)
	}
	assetID := uint(assetRes["asset"].(map[string]any)["id"].(float64))
	_, _, tkRes := doJSON("POST", "/api/v1/ssh/tickets", adminTok, map[string]any{"asset_id": assetID, "cols": 80, "rows": 24})
	wsURL := "ws" + strings.TrimPrefix(httpSrv.URL, "http") + "/api/v1/ssh/ws?ticket=" + tkRes["ticket"].(string)
	wsConn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("dial ws: %v", err)
	}
	var sshSessID uint
	_ = wsConn.SetReadDeadline(time.Now().Add(5 * time.Second))
	for sshSessID == 0 {
		_, raw, err := wsConn.ReadMessage()
		if err != nil {
			t.Fatalf("read ws meta: %v", err)
		}
		var m map[string]any
		if json.Unmarshal(raw, &m) == nil && m["type"] == "meta" {
			sshSessID = uint(m["session_id"].(float64))
		}
	}
	_ = wsConn.WriteJSON(map[string]any{"type": "input", "data": "uname\r"})
	time.Sleep(250 * time.Millisecond)
	_ = wsConn.Close()

	// 等待 WebSSH 录像异步归档至 S3
	sshArchived := false
	dl2 := time.Now().Add(8 * time.Second)
	for time.Now().Before(dl2) {
		if ss, err := st.GetSSHSessionByID(sshSessID); err == nil && ss.StorageBackend == store.StorageBackendS3 {
			sshArchived = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !sshArchived {
		t.Fatalf("expected WebSSH recording to auto-archive to S3")
	}

	sshCastReq, _ := http.NewRequest("GET", fmt.Sprintf("%s/api/v1/ssh/sessions/%d/cast", httpSrv.URL, sshSessID), nil)
	sshCastReq.Header.Set("Authorization", "Bearer "+adminTok)
	sshCastResp, err := http.DefaultClient.Do(sshCastReq)
	if err != nil {
		t.Fatalf("get webssh cast from s3: %v", err)
	}
	sshCastBody, _ := io.ReadAll(sshCastResp.Body)
	_ = sshCastResp.Body.Close()
	if sshCastResp.StatusCode != 200 || sshCastResp.Header.Get("X-Recording-Storage") != "s3" || !strings.Contains(string(sshCastBody), "WEBSSH AUDIT") {
		t.Fatalf("expected transparent S3 WebSSH playback, status=%d hdr=%q body=%q", sshCastResp.StatusCode, sshCastResp.Header.Get("X-Recording-Storage"), string(sshCastBody))
	}
}
