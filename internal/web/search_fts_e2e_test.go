package web_test

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"op-audit/internal/storage"
	"op-audit/internal/store"
	"op-audit/internal/web"
)

func makeE2ECastGz(t *testing.T, frames [][3]any) []byte {
	t.Helper()
	var buf bytes.Buffer
	buf.WriteString(`{"version":2,"width":120,"height":36,"timestamp":1734500000}` + "\n")
	for _, fr := range frames {
		b, _ := json.Marshal(fr)
		buf.Write(b)
		buf.WriteByte('\n')
	}
	var out bytes.Buffer
	gw := gzip.NewWriter(&out)
	_, _ = gw.Write(buf.Bytes())
	_ = gw.Close()
	return out.Bytes()
}

func TestGlobalFTS5SearchCrossRecordingJumpAndS3BackfillE2E(t *testing.T) {
	tmp := t.TempDir()
	recordsDir := filepath.Join(tmp, "records")
	_ = os.MkdirAll(recordsDir, 0750)
	rulesPath := filepath.Join(tmp, "rules.yaml")
	_ = os.WriteFile(rulesPath, []byte("version: 1\ndefault_action: allow\nrules: []\n"), 0640)

	// 启动内存 Mock S3（复用 storage_e2e_test.go 的 startWebMockS3）
	s3Mock := startWebMockS3(t)
	s3Mock.mu.Lock()
	s3Mock.buckets["fts-bucket"] = true
	s3Mock.mu.Unlock()

	st, err := store.Open(filepath.Join(tmp, "audit.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()
	if _, err := st.EnsureDefaultUsers("Admin@123456", "Viewer@123456"); err != nil {
		t.Fatalf("EnsureDefaultUsers: %v", err)
	}

	s3Host := strings.TrimPrefix(s3Mock.srv.URL, "http://")
	sm, err := storage.NewManager(storage.Config{
		Backend:          storage.BackendS3,
		LocalDir:         recordsDir,
		S3Endpoint:       s3Host,
		S3Bucket:         "fts-bucket",
		S3AccessKey:      "testkey",
		S3SecretKey:      "testsecret",
		S3Prefix:         "rec",
		S3UseSSL:         false,
		S3ForcePathStyle: true,
		DeleteLocalAfter: true,
	})
	if err != nil {
		t.Fatalf("storage.NewManager: %v", err)
	}

	srv := web.NewServer(web.ServerOptions{
		Store:      st,
		StorageMgr: sm,
		RulesPath:  rulesPath,
		RecordsDir: recordsDir,
		JWTSecret:  "fts-e2e-secret-key-2026",
	})
	defer srv.Close()

	doReq := func(method, path, token string, body any) (int, []byte) {
		var rdr *bytes.Reader
		if body != nil {
			raw, _ := json.Marshal(body)
			rdr = bytes.NewReader(raw)
		} else {
			rdr = bytes.NewReader(nil)
		}
		req := httptest.NewRequest(method, path, rdr)
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		srv.Engine().ServeHTTP(w, req)
		return w.Code, w.Body.Bytes()
	}

	login := func(u, p string) string {
		code, raw := doReq("POST", "/api/v1/auth/login", "", map[string]string{"username": u, "password": p})
		if code != 200 {
			t.Fatalf("login %s failed: %d %s", u, code, string(raw))
		}
		var resp struct {
			Token string `json:"token"`
		}
		_ = json.Unmarshal(raw, &resp)
		return resp.Token
	}

	adminTok := login("admin", "Admin@123456")
	viewerTok := login("viewer", "Viewer@123456")

	// 1. 准备一场本地 eBPF TTY 录像（23.4s 处出现 ERR_DB_TIMEOUT_9981）
	ttyCast := makeE2ECastGz(t, [][3]any{
		{1.0, "o", "Starting payment worker...\r\n"},
		{23.4, "o", "\x1b[31mFATAL: ERR_DB_TIMEOUT_9981 连接池耗尽\x1b[0m\r\n"},
		{25.0, "o", "Retrying...\r\n"},
	})
	ttyPath := filepath.Join(recordsDir, "tty_local_1.cast.gz")
	if err := os.WriteFile(ttyPath, ttyCast, 0640); err != nil {
		t.Fatalf("write tty cast: %v", err)
	}
	ttySess := &store.TTYSession{
		SessionUID:     "tty-e2e-fts-1",
		SessionKey:     "key-1",
		AgentID:        "node-bj-01",
		Hostname:       "pay-worker-01",
		Username:       "ops",
		TTYName:        "pts/0",
		FileName:       "tty_local_1.cast.gz",
		FilePath:       ttyPath,
		FileSize:       int64(len(ttyCast)),
		StorageBackend: store.StorageBackendLocal,
		Status:         store.SessionStatusArchived,
		StartedAt:      time.Now().Add(-10 * time.Minute),
	}
	if err := st.CreateSession(ttySess); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}

	// 2. 准备一场仅存在 S3/MinIO 的 K8s/SSH 录像（41.8s 处出现 prod-deploy.yaml），验证跨 S3 透明补全索引
	sshCast := makeE2ECastGz(t, [][3]any{
		{3.2, "o", "kubectl get pods -n prod\r\n"},
		{41.8, "o", "kubectl apply -f prod-deploy.yaml --record\r\n"},
		{44.0, "o", "deployment.apps/gateway configured\r\n"},
	})
	s3ObjKey := "rec/k8s/2026-12/k8s_s3_only.cast.gz"
	s3Mock.mu.Lock()
	s3Mock.objects["fts-bucket/"+s3ObjKey] = sshCast
	s3Mock.mu.Unlock()

	sshSess := &store.SSHSession{
		SessionUID:     "k8s-e2e-fts-2",
		AssetName:      "[K8s] prod-cluster/gateway-pod",
		Host:           "10.200.1.15",
		Port:           6443,
		RemoteUser:     "container:app",
		WebUserID:      1,
		WebUsername:    "admin",
		FileName:       "k8s_s3_only.cast.gz",
		FilePath:       filepath.Join(recordsDir, "deleted_after_s3.cast.gz"), // 本地不存在，仅 S3 存在
		FileSize:       int64(len(sshCast)),
		StorageBackend: store.StorageBackendS3,
		StorageKey:     s3ObjKey,
		Status:         store.SSHSessionClosed,
		StartedAt:      time.Now().Add(-5 * time.Minute),
	}
	if err := st.CreateSSHSession(sshSess); err != nil {
		t.Fatalf("CreateSSHSession: %v", err)
	}
	_ = st.CreateSSHCommandLog(&store.SSHCommandLog{
		SessionID:   sshSess.ID,
		SessionUID:  sshSess.SessionUID,
		AssetName:   sshSess.AssetName,
		Host:        sshSess.Host,
		RemoteUser:  sshSess.RemoteUser,
		WebUsername: "admin",
		Command:     "kubectl apply -f prod-deploy.yaml",
		RiskLevel:   store.SSHRiskNormal,
		Action:      "ALLOW",
		RelSec:      41.8,
		ExecutedAt:  time.Now(),
	})

	// 3. 安全鉴权检查：未登录 401；只读用户调 backfill/rebuild 必须 403
	if code, _ := doReq("GET", "/api/v1/search/global?q=ERR_DB_TIMEOUT_9981", "", nil); code != 401 {
		t.Fatalf("expected 401 for unauthenticated search, got %d", code)
	}
	if code, _ := doReq("POST", "/api/v1/search/backfill", viewerTok, map[string]any{"force": false}); code != 403 {
		t.Fatalf("expected 403 for viewer backfill, got %d", code)
	}
	if code, _ := doReq("POST", "/api/v1/search/rebuild", viewerTok, map[string]any{}); code != 403 {
		t.Fatalf("expected 403 for viewer rebuild, got %d", code)
	}

	// 4. 管理员一键补全索引（应同时索引本地 TTY 录像 + S3-only K8s 录像）
	code, raw := doReq("POST", "/api/v1/search/backfill", adminTok, map[string]any{"force": true})
	if code != 200 {
		t.Fatalf("backfill failed: %d %s", code, string(raw))
	}
	var bfResp struct {
		OK            bool `json:"ok"`
		IndexedTTY    int  `json:"indexed_tty"`
		IndexedSSH    int  `json:"indexed_ssh"`
		ChunksWritten int  `json:"chunks_written"`
		Failed        int  `json:"failed"`
	}
	_ = json.Unmarshal(raw, &bfResp)
	if !bfResp.OK || bfResp.IndexedTTY != 1 || bfResp.IndexedSSH != 1 || bfResp.ChunksWritten < 2 || bfResp.Failed != 0 {
		t.Fatalf("unexpected backfill result: %+v", bfResp)
	}

	// 5. 只读用户执行全局全文检索：命中 TTY 23.4s 屏幕输出（含中文“连接池耗尽”）
	code, raw = doReq("GET", "/api/v1/search/global?q=ERR_DB_TIMEOUT_9981", viewerTok, nil)
	if code != 200 {
		t.Fatalf("global search failed: %d %s", code, string(raw))
	}
	var g1 store.GlobalSearchResult
	_ = json.Unmarshal(raw, &g1)
	if g1.Engine != store.FTSEngineSQLiteTrigram || g1.RecordingsTotal != 1 || len(g1.Recordings) != 1 {
		t.Fatalf("expected 1 TTY recording hit via FTS5 trigram, got %+v", g1)
	}
	if g1.Recordings[0].SessionType != store.RecordingTypeTTY || g1.Recordings[0].SessionID != ttySess.ID || g1.Recordings[0].MatchSec != 23.4 {
		t.Fatalf("unexpected TTY hit jump target: %+v", g1.Recordings[0])
	}

	// 6. 检索仅存 S3 的 K8s 录像：同时命中跨录像搜屏 (41.8s, protocol=k8s_exec) 与命令审计！
	code, raw = doReq("GET", "/api/v1/search/global?q=prod-deploy.yaml", viewerTok, nil)
	if code != 200 {
		t.Fatalf("global search S3 failed: %d %s", code, string(raw))
	}
	var g2 store.GlobalSearchResult
	_ = json.Unmarshal(raw, &g2)
	if g2.RecordingsTotal != 1 || g2.CommandsTotal != 1 {
		t.Fatalf("expected recordings=1 & commands=1 for S3 K8s session, got rec=%d cmd=%d", g2.RecordingsTotal, g2.CommandsTotal)
	}
	if g2.Recordings[0].SessionType != store.RecordingTypeSSH || g2.Recordings[0].Protocol != "k8s_exec" || g2.Recordings[0].MatchSec != 41.8 {
		t.Fatalf("unexpected K8s recording hit: %+v", g2.Recordings[0])
	}

	// 7. 恶意 FTS5 语法注入负载必须返回 200（绝不 500 崩溃）
	code, _ = doReq("GET", `/api/v1/search/global?q=%22%20OR%201%3D1%20--%20()%20*`, viewerTok, nil)
	if code != 200 {
		t.Fatalf("malicious FTS5 syntax query should return 200 safely, got %d", code)
	}

	// 8. 管理员重建索引与状态校验
	code, raw = doReq("POST", "/api/v1/search/rebuild", adminTok, map[string]any{"force_recordings": false})
	if code != 200 {
		t.Fatalf("rebuild failed: %d %s", code, string(raw))
	}

	// 9. 删除 TTY 录像后，搜屏结果必须实时清除
	code, raw = doReq("DELETE", fmt.Sprintf("/api/v1/sessions/%d", ttySess.ID), adminTok, nil)
	if code != 200 {
		t.Fatalf("delete tty session failed: %d %s", code, string(raw))
	}
	code, raw = doReq("GET", "/api/v1/search/recordings?q=ERR_DB_TIMEOUT_9981", viewerTok, nil)
	if code != 200 {
		t.Fatalf("search after delete failed: %d %s", code, string(raw))
	}
	var afterDel struct {
		Total int64 `json:"total"`
	}
	_ = json.Unmarshal(raw, &afterDel)
	if afterDel.Total != 0 {
		t.Fatalf("expected 0 hits after session deletion, got %d", afterDel.Total)
	}
}
