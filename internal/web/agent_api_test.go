package web

import (
	"compress/gzip"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"op-audit/internal/agentclient"
	"op-audit/internal/rules"
	"op-audit/internal/store"
)

func TestMultiHostAgentServerProtocolE2E(t *testing.T) {
	dir := t.TempDir()
	dbStore, err := store.Open(filepath.Join(dir, "central.db"))
	if err != nil {
		t.Fatalf("open central db: %v", err)
	}
	defer dbStore.Close()

	_, _ = dbStore.EnsureDefaultUsers("Admin@123456", "Viewer@123456")
	rulesBytes, err := os.ReadFile("../../rules.yaml")
	if err != nil {
		t.Fatalf("read rules.yaml: %v", err)
	}
	serverRulesPath := filepath.Join(dir, "server-rules.yaml")
	_ = os.WriteFile(serverRulesPath, rulesBytes, 0640)
	if _, err := dbStore.EnsureInitialPolicy(rulesBytes); err != nil {
		t.Fatalf("init policy: %v", err)
	}
	enrollTok, err := dbStore.GetOrCreateEnrollToken("")
	if err != nil {
		t.Fatalf("enroll token: %v", err)
	}

	serverRecordsDir := filepath.Join(dir, "server-records")
	srv := NewServer(ServerOptions{
		Store:      dbStore,
		RulesPath:  serverRulesPath,
		RecordsDir: serverRecordsDir,
		JWTSecret:  "e2e-test-secret-key-32-bytes-minimum",
	})
	ts := httptest.NewServer(srv.Engine())
	defer ts.Close()

	// 创建模拟远端主机的 Agent Client
	agentSpool := filepath.Join(dir, "agent-spool")
	agentRulesCache := filepath.Join(dir, "agent-rules-cache.yaml")
	var appliedCount atomic.Int32

	cli, err := agentclient.New(agentclient.Options{
		ServerURL:        ts.URL,
		EnrollToken:      enrollTok,
		AgentID:          "agent-worker-99",
		GroupName:        "prod-cluster",
		SpoolDir:         agentSpool,
		RulesCachePath:   agentRulesCache,
		KeepLocalRecords: true,
		HeartbeatSec:     1,
		StatusProvider: func() agentclient.RuntimeSnapshot {
			return agentclient.RuntimeSnapshot{
				LSMMode:          "auto",
				LSMExecActive:    true,
				LSMVFSActive:     true,
				LSMScope:         "login_or_tty",
				AttachedHooks:    []string{"lsm/bprm_check_security", "lsm/file_open"},
				RecordingEnabled: true,
				ActiveSessions:   1,
			}
		},
		OnApplyRules: func(cfg *rules.RuleConfig) error {
			appliedCount.Add(1)
			return nil
		},
	})
	if err != nil {
		t.Fatalf("new agentclient: %v", err)
	}
	cli.Start()
	defer cli.Close()

	// 1. 验证 Agent 已自动注册并同步策略 v1
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if cli.RulesVersion() >= 1 && appliedCount.Load() >= 1 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if cli.RulesVersion() != 1 {
		t.Fatalf("expected agent to sync policy v1, got v%d", cli.RulesVersion())
	}

	// 2. Agent 上报会话元数据 + 关联高危阻断事件（含重复投递验证幂等去重）+ 上传真实 .cast.gz
	castFile := filepath.Join(dir, "4026531840_pts5_1000_1797500000.cast.gz")
	f, err := os.Create(castFile)
	if err != nil {
		t.Fatalf("create cast: %v", err)
	}
	gw := gzip.NewWriter(f)
	_, _ = gw.Write([]byte(`{"version":2,"width":100,"height":30,"timestamp":1797500000}` + "\n"))
	_, _ = gw.Write([]byte(`[0.2,"o","rm -rf /data\r\n"]` + "\n"))
	_, _ = gw.Write([]byte(`[0.5,"o","\x1b[41;37m[SECURITY BLOCKED] remote agent test\x1b[0m\r\n"]` + "\n"))
	_ = gw.Close()
	_ = f.Close()

	sessUID := "agent-worker-99:4026531840_pts5_1000_1797500000.cast.gz"
	cli.EnqueueSessionUpsert(store.TTYSession{
		SessionUID:   sessUID,
		SessionKey:   "4026531840_pts5_1000",
		MntNsInum:    4026531840,
		TTYName:      "pts5",
		LoginUID:     1000,
		Username:     "remote-ops",
		FileName:     "4026531840_pts5_1000_1797500000.cast.gz",
		Status:       store.SessionStatusArchived,
		StartedAt:    time.Now().Add(-time.Minute),
		DurationSec:  0.5,
		BlockedCount: 1,
	})
	dupEvent := store.AuditEvent{
		EventUID:   "ev-remote-unique-001",
		EventType:  "BLOCKED",
		Source:     "lsm:bprm_check(EPERM)",
		RuleID:     "RULE-RM-002",
		Severity:   "CRITICAL",
		Action:     "KILL",
		Pid:        5555,
		LoginUID:   1000,
		Username:   "remote-ops",
		TTYName:    "pts5",
		Binary:     "rm",
		Target:     "/data",
		SessionKey: "4026531840_pts5_1000",
		SessionUID: sessUID,
		RelSec:     0.5,
		OccurredAt: time.Now(),
	}
	cli.EnqueueEvent(dupEvent)
	cli.EnqueueEvent(dupEvent) // 故意重复投递测试幂等去重
	cli.EnqueueRecordingUpload(sessUID, castFile)

	// 等待上传与入库完成
	deadline = time.Now().Add(5 * time.Second)
	var uploadedSess *store.TTYSession
	for time.Now().Before(deadline) {
		s, err := dbStore.GetSessionByUID(sessUID)
		if err == nil && s.Uploaded && s.FileSize > 0 {
			uploadedSess = s
			break
		}
		time.Sleep(80 * time.Millisecond)
	}
	if uploadedSess == nil {
		t.Fatalf("timed out waiting for remote session .cast.gz upload")
	}

	// 验证事件已入库、已自动去重为 1 条，并自动关联到 uploadedSess.ID
	evs, totalEv, err := dbStore.ListAuditEvents(store.EventQuery{AgentID: "agent-worker-99"})
	if err != nil || totalEv != 1 || evs[0].SessionID == nil || *evs[0].SessionID != uploadedSess.ID {
		t.Fatalf("expected 1 deduplicated linked remote event, got total=%d err=%v evs=%+v", totalEv, err, evs)
	}

	// 3. 管理员在中心后台发布新策略 v2 -> Agent 应在心跳中自动拉取并热更新至 v2
	adminTok := loginAs(t, srv, "admin", "Admin@123456")
	viewerTok := loginAs(t, srv, "viewer", "Viewer@123456")

	wPut := doJSON(t, srv, http.MethodPut, "/api/v1/rules", adminTok, map[string]any{
		"raw_yaml": string(rulesBytes) + "\n# policy v2 comment\n",
		"comment":  "push v2 to all agents",
	})
	if wPut.Code != http.StatusOK {
		t.Fatalf("admin update rules failed: %d %s", wPut.Code, wPut.Body.String())
	}

	deadline = time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if cli.RulesVersion() >= 2 {
			break
		}
		time.Sleep(80 * time.Millisecond)
	}
	if cli.RulesVersion() != 2 {
		t.Fatalf("expected agent to auto-pull policy v2, still v%d", cli.RulesVersion())
	}

	// 4. Viewer 可以通过中心后台在线回放远端 Agent 上传的录像，但无权查看接入密钥或禁用节点
	wCast := doJSON(t, srv, http.MethodGet, "/api/v1/sessions/1/cast", viewerTok, nil)
	if wCast.Code != http.StatusOK || !strings.Contains(wCast.Body.String(), "remote agent test") {
		t.Fatalf("viewer playback of remote uploaded cast failed: %d %s", wCast.Code, wCast.Body.String())
	}
	if w := doJSON(t, srv, http.MethodGet, "/api/v1/agents/enroll", viewerTok, nil); w.Code != http.StatusForbidden {
		t.Fatalf("viewer GET enroll token expected 403, got %d", w.Code)
	}

	// 5. 验证 /api/v1/agents 汇总展示 agent-worker-99 在线且规则版本为 v2
	wAgents := doJSON(t, srv, http.MethodGet, "/api/v1/agents", adminTok, nil)
	if wAgents.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/agents failed: %d", wAgents.Code)
	}
	var agResp struct {
		DesiredRulesVersion int64         `json:"desired_rules_version"`
		Items               []store.Agent `json:"items"`
	}
	_ = json.Unmarshal(wAgents.Body.Bytes(), &agResp)
	if agResp.DesiredRulesVersion != 2 || len(agResp.Items) != 1 || agResp.Items[0].RulesVersion != 2 || agResp.Items[0].Status != store.AgentStatusOnline {
		t.Fatalf("unexpected agents response: %+v", agResp)
	}
}
