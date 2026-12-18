package web

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"op-audit/internal/rules"
	"op-audit/internal/store"
)

func setupTestServer(t *testing.T) (*Server, *store.Store, string) {
	t.Helper()
	dir := t.TempDir()
	dbStore, err := store.Open(filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = dbStore.Close() })

	if _, err := dbStore.EnsureDefaultUsers("Admin@123456", "Viewer@123456"); err != nil {
		t.Fatalf("seed users: %v", err)
	}
	recDir := filepath.Join(dir, "records")
	if _, err := dbStore.SeedDemoData(recDir); err != nil {
		t.Fatalf("seed demo: %v", err)
	}

	rulesSrc, err := os.ReadFile("../../rules.yaml")
	if err != nil {
		t.Fatalf("read rules.yaml: %v", err)
	}
	rulesDst := filepath.Join(dir, "rules.yaml")
	if err := os.WriteFile(rulesDst, rulesSrc, 0640); err != nil {
		t.Fatalf("write temp rules.yaml: %v", err)
	}

	reloadedCount := 0
	srv := NewServer(ServerOptions{
		Store:      dbStore,
		RulesPath:  rulesDst,
		RecordsDir: recDir,
		JWTSecret:  "unit-test-jwt-secret-key-32-bytes-long",
		ReloadFunc: func(cfg *rules.RuleConfig) error {
			reloadedCount++
			return nil
		},
	})
	_ = reloadedCount
	return srv, dbStore, dir
}

func doJSON(t *testing.T, srv *Server, method, path, token string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var rdr *bytes.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rdr = bytes.NewReader(b)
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
	return w
}

func loginAs(t *testing.T, srv *Server, username, password string) string {
	t.Helper()
	w := doJSON(t, srv, http.MethodPost, "/api/v1/auth/login", "", map[string]string{
		"username": username,
		"password": password,
	})
	if w.Code != http.StatusOK {
		t.Fatalf("login %s failed: status=%d body=%s", username, w.Code, w.Body.String())
	}
	var resp struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	if resp.Token == "" {
		t.Fatalf("empty token for %s", username)
	}
	return resp.Token
}

func TestRBACAdminVsViewer(t *testing.T) {
	srv, _, _ := setupTestServer(t)

	// 1. 未认证请求必须返回 401
	if w := doJSON(t, srv, http.MethodGet, "/api/v1/dashboard/stats", "", nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthenticated, got %d", w.Code)
	}

	adminTok := loginAs(t, srv, "admin", "Admin@123456")
	viewerTok := loginAs(t, srv, "viewer", "Viewer@123456")

	// 2. 普通查看用户可访问只读接口（看板、录像列表/回放、审计日志搜索、规则只读）
	for _, ep := range []string{
		"/api/v1/dashboard/stats",
		"/api/v1/sessions?has_alerts=true",
		"/api/v1/sessions/1/cast",
		"/api/v1/sessions/1/transcript",
		"/api/v1/events?severity=CRITICAL&q=shadow",
		"/api/v1/events/export?format=csv",
		"/api/v1/rules",
		"/api/v1/oplogs",
	} {
		if w := doJSON(t, srv, http.MethodGet, ep, viewerTok, nil); w.Code != http.StatusOK {
			t.Fatalf("viewer GET %s expected 200, got %d: %s", ep, w.Code, w.Body.String())
		}
	}

	// 3. 普通查看用户访问所有管理员写接口必须返回 403 Forbidden
	adminOnlyCases := []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodGet, "/api/v1/users", nil},
		{http.MethodPost, "/api/v1/users", map[string]any{"username": "hacker", "password": "Password123", "role": "admin"}},
		{http.MethodPut, "/api/v1/events/1/status", map[string]any{"status": "resolved", "note": "x"}},
		{http.MethodPut, "/api/v1/rules", map[string]any{"raw_yaml": "version: '3.0'"}},
		{http.MethodPost, "/api/v1/rules/reload", nil},
		{http.MethodDelete, "/api/v1/sessions/1", nil},
		{http.MethodPost, "/api/v1/sessions/resync", nil},
	}
	for _, tc := range adminOnlyCases {
		if w := doJSON(t, srv, tc.method, tc.path, viewerTok, tc.body); w.Code != http.StatusForbidden {
			t.Fatalf("viewer %s %s expected 403, got %d: %s", tc.method, tc.path, w.Code, w.Body.String())
		}
	}

	// 4. 管理员可执行用户管理、事件处置、规则热更新与最后管理员保护
	w := doJSON(t, srv, http.MethodPost, "/api/v1/users", adminTok, map[string]any{
		"username":     "auditor2",
		"display_name": "二级审计员",
		"password":     "Audit@2026",
		"role":         "viewer",
	})
	if w.Code != http.StatusCreated {
		t.Fatalf("admin create user expected 201, got %d: %s", w.Code, w.Body.String())
	}

	// 禁止禁用最后一个活跃管理员
	w = doJSON(t, srv, http.MethodPut, "/api/v1/users/1", adminTok, map[string]any{"enabled": false})
	if w.Code != http.StatusBadRequest {
		t.Fatalf("disabling last admin expected 400, got %d: %s", w.Code, w.Body.String())
	}

	// 管理员处置告警事件
	w = doJSON(t, srv, http.MethodPut, "/api/v1/events/1/status", adminTok, map[string]any{
		"status": "resolved",
		"note":   "已确认并复核",
	})
	if w.Code != http.StatusOK {
		t.Fatalf("admin handle event expected 200, got %d: %s", w.Code, w.Body.String())
	}

	// 验证录像解压回放输出有效 asciinema v2 格式
	wCast := doJSON(t, srv, http.MethodGet, "/api/v1/sessions/1/cast", viewerTok, nil)
	if wCast.Code != http.StatusOK || !strings.Contains(wCast.Body.String(), `"version":2`) || !strings.Contains(wCast.Body.String(), "SECURITY BLOCKED") {
		t.Fatalf("unexpected cast response: status=%d body=%s", wCast.Code, wCast.Body.String())
	}

	// 验证普通用户只能看到自己的操作日志（看不到 admin 的 USER_CREATE 等记录）
	wOps := doJSON(t, srv, http.MethodGet, "/api/v1/oplogs", viewerTok, nil)
	if strings.Contains(wOps.Body.String(), "USER_CREATE") {
		t.Fatalf("viewer should not see admin operation logs: %s", wOps.Body.String())
	}
}
