package web_test

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"op-audit/internal/store"
	"op-audit/internal/web"
)

type capturedSMTPMessage struct {
	MailFrom string
	RcptTo   []string
	Data     string
}

// startMockSMTPServer 启动一个进程内纯 Go TCP SMTP 服务端用于端到端验证邮件通道与防 CRLF 注入
func startMockSMTPServer(t *testing.T) (addr string, getMessages func() []capturedSMTPMessage, cleanup func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock smtp: %v", err)
	}
	var mu sync.Mutex
	var msgs []capturedSMTPMessage

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				rw := bufio.NewReadWriter(bufio.NewReader(c), bufio.NewWriter(c))
				writeLine := func(s string) {
					_, _ = rw.WriteString(s + "\r\n")
					_ = rw.Flush()
				}
				writeLine("220 mock-smtp.local ESMTP OpAuditTest")
				var cur capturedSMTPMessage
				inData := false
				var dataBuf strings.Builder
				for {
					line, err := rw.ReadString('\n')
					if err != nil {
						return
					}
					if inData {
						if line == ".\r\n" || line == ".\n" {
							inData = false
							cur.Data = dataBuf.String()
							mu.Lock()
							msgs = append(msgs, cur)
							mu.Unlock()
							cur = capturedSMTPMessage{}
							dataBuf.Reset()
							writeLine("250 2.0.0 Ok queued")
							continue
						}
						dataBuf.WriteString(line)
						continue
					}
					trimmed := strings.TrimSpace(line)
					upper := strings.ToUpper(trimmed)
					switch {
					case strings.HasPrefix(upper, "EHLO ") || strings.HasPrefix(upper, "HELO "):
						writeLine("250-mock-smtp.local")
						writeLine("250 SIZE 10485760")
					case strings.HasPrefix(upper, "MAIL FROM:"):
						cur.MailFrom = strings.TrimSpace(trimmed[len("MAIL FROM:"):])
						writeLine("250 Ok")
					case strings.HasPrefix(upper, "RCPT TO:"):
						cur.RcptTo = append(cur.RcptTo, strings.TrimSpace(trimmed[len("RCPT TO:"):]))
						writeLine("250 Ok")
					case upper == "DATA":
						inData = true
						writeLine("354 End data with <CR><LF>.<CR><LF>")
					case upper == "QUIT":
						writeLine("221 Bye")
						return
					default:
						writeLine("250 Ok")
					}
				}
			}(conn)
		}
	}()

	return ln.Addr().String(), func() []capturedSMTPMessage {
			mu.Lock()
			defer mu.Unlock()
			out := make([]capturedSMTPMessage, len(msgs))
			copy(out, msgs)
			return out
		}, func() {
			_ = ln.Close()
		}
}

func TestWesternSaaSIntegrationsSIEMMetricsAndOIDCGroupSyncE2E(t *testing.T) {
	dir := t.TempDir()
	recordsDir := filepath.Join(dir, "records")
	_ = os.MkdirAll(recordsDir, 0750)
	rulesPath := filepath.Join(dir, "rules.yaml")
	_ = os.WriteFile(rulesPath, []byte("version: \"3.0\"\nrecording:\n  enabled: true\n"), 0640)

	st, err := store.Open(filepath.Join(dir, "western_saas.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()
	_, _ = st.EnsureDefaultUsers("Admin@123456", "Viewer@123456")

	const promToken = "prom-scrape-secret-xyz-2026"
	webSrv := web.NewServer(web.ServerOptions{
		Store:        st,
		RulesPath:    rulesPath,
		RecordsDir:   recordsDir,
		JWTSecret:    "western-saas-e2e-jwt-secret-0123456789",
		MetricsToken: promToken,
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

	_, _, adminLogin := doJSON("POST", "/api/v1/auth/login", "", map[string]string{"username": "admin", "password": "Admin@123456"})
	adminTok := adminLogin["token"].(string)
	_, _, viewerLogin := doJSON("POST", "/api/v1/auth/login", "", map[string]string{"username": "viewer", "password": "Viewer@123456"})
	viewerTok := viewerLogin["token"].(string)

	// ==================== 1. 欧美告警通道 E2E (Slack / Teams / PagerDuty / Discord / SMTP) ====================
	var (
		hookMu           sync.Mutex
		slackPayloads    []map[string]any
		teamsPayloads    []map[string]any
		pdPayloads       []map[string]any
		discordPayloads  []map[string]any
		splunkPayloads   []map[string]any
		splunkAuthHeader string
		ddPayloads       []map[string]any
		ddAPIKeyHeader   string
	)

	mockSaaS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		hookMu.Lock()
		defer hookMu.Unlock()
		switch r.URL.Path {
		case "/slack":
			var m map[string]any
			_ = json.Unmarshal(raw, &m)
			slackPayloads = append(slackPayloads, m)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
		case "/teams":
			var m map[string]any
			_ = json.Unmarshal(raw, &m)
			teamsPayloads = append(teamsPayloads, m)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("1"))
		case "/pagerduty":
			var m map[string]any
			_ = json.Unmarshal(raw, &m)
			pdPayloads = append(pdPayloads, m)
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"status":"success","dedup_key":"ok"}`))
		case "/discord":
			var m map[string]any
			_ = json.Unmarshal(raw, &m)
			discordPayloads = append(discordPayloads, m)
			w.WriteHeader(http.StatusNoContent)
		case "/splunk/hec":
			splunkAuthHeader = r.Header.Get("Authorization")
			var m map[string]any
			_ = json.Unmarshal(raw, &m)
			splunkPayloads = append(splunkPayloads, m)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"text":"Success","code":0}`))
		case "/datadog/logs":
			ddAPIKeyHeader = r.Header.Get("DD-API-KEY")
			var arr []map[string]any
			_ = json.Unmarshal(raw, &arr)
			ddPayloads = append(ddPayloads, arr...)
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer mockSaaS.Close()

	smtpAddr, getSMTPMsgs, closeSMTP := startMockSMTPServer(t)
	defer closeSMTP()

	// Viewer 不能创建告警渠道
	if code, _, _ := doJSON("POST", "/api/v1/notify/channels", viewerTok, map[string]any{
		"name": "blocked-by-rbac", "type": "slack", "webhook_url": mockSaaS.URL + "/slack", "enabled": true,
	}); code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer creating notify channel, got %d", code)
	}

	// PagerDuty 缺少 Routing Key (secret) 应被拒绝 (400)
	if code, _, _ := doJSON("POST", "/api/v1/notify/channels", adminTok, map[string]any{
		"name": "bad-pd", "type": "pagerduty", "webhook_url": "", "enabled": true,
	}); code != http.StatusBadRequest {
		t.Fatalf("expected 400 for pagerduty without secret, got %d", code)
	}

	// Email 拒绝非法协议
	if code, _, _ := doJSON("POST", "/api/v1/notify/channels", adminTok, map[string]any{
		"name": "bad-email", "type": "email", "webhook_url": "ftp://invalid.local", "enabled": true,
	}); code != http.StatusBadRequest {
		t.Fatalf("expected 400 for email with non-smtp scheme, got %d", code)
	}

	// 创建 5 个欧美主流通道并逐个发起测试推送
	channelDefs := []struct {
		name   string
		chType string
		url    string
		secret string
	}{
		{"SecOps Slack", "slack", mockSaaS.URL + "/slack", ""},
		{"Infra Teams", "teams", mockSaaS.URL + "/teams", ""},
		{"OnCall PagerDuty", "pagerduty", mockSaaS.URL + "/pagerduty", "pd-routing-secret-999"},
		{"Security Discord", "discord", mockSaaS.URL + "/discord", ""},
		{"SOC SMTP", "email", fmt.Sprintf("smtp://%s?from=opaudit@corp.com&to=secops@corp.com,oncall@corp.com", smtpAddr), ""},
	}
	for _, cd := range channelDefs {
		code, raw, out := doJSON("POST", "/api/v1/notify/channels", adminTok, map[string]any{
			"name":         cd.name,
			"type":         cd.chType,
			"webhook_url":  cd.url,
			"secret":       cd.secret,
			"enabled":      true,
			"min_severity": "LOW",
			"event_types":  "BLOCKED,ALERT",
		})
		if code != http.StatusCreated {
			t.Fatalf("create %s channel failed (%d): %s", cd.chType, code, raw)
		}
		chObj := out["channel"].(map[string]any)
		chID := int(chObj["id"].(float64))

		tCode, tRaw, tOut := doJSON("POST", fmt.Sprintf("/api/v1/notify/channels/%d/test", chID), adminTok, nil)
		if tCode != http.StatusOK || tOut["ok"] != true {
			t.Fatalf("test %s channel failed (%d): %s", cd.chType, tCode, tRaw)
		}
	}

	// 核验 GET /api/v1/notify/channels 绝不泄露 PagerDuty Routing Key
	listCode, listRaw, _ := doJSON("GET", "/api/v1/notify/channels", adminTok, nil)
	if listCode != http.StatusOK {
		t.Fatalf("list notify channels failed: %d", listCode)
	}
	if strings.Contains(listRaw, "pd-routing-secret-999") {
		t.Fatalf("notify channel list leaked plaintext secret!")
	}

	// 核验 Slack Block Kit / Teams Adaptive Card / PagerDuty Events v2 / Discord Embed / SMTP 载荷结构
	hookMu.Lock()
	if len(slackPayloads) != 1 || slackPayloads[0]["attachments"] == nil {
		t.Fatalf("expected Slack Block Kit attachment payload, got %+v", slackPayloads)
	}
	if len(teamsPayloads) != 1 || teamsPayloads[0]["type"] != "message" {
		t.Fatalf("expected Teams Adaptive Card message payload, got %+v", teamsPayloads)
	}
	if len(pdPayloads) != 1 || pdPayloads[0]["routing_key"] != "pd-routing-secret-999" || pdPayloads[0]["event_action"] != "trigger" {
		t.Fatalf("expected PagerDuty v2 trigger payload with routing_key, got %+v", pdPayloads)
	}
	if len(discordPayloads) != 1 || discordPayloads[0]["embeds"] == nil {
		t.Fatalf("expected Discord embed payload, got %+v", discordPayloads)
	}
	hookMu.Unlock()

	smtpMsgs := getSMTPMsgs()
	if len(smtpMsgs) != 1 {
		t.Fatalf("expected 1 SMTP test message, got %d", len(smtpMsgs))
	}
	if len(smtpMsgs[0].RcptTo) != 2 || !strings.Contains(smtpMsgs[0].Data, "Subject: [OpAudit ") {
		t.Fatalf("unexpected SMTP envelope/data: %+v", smtpMsgs[0])
	}

	// ==================== 2. SIEM 实时导出 E2E (Syslog RFC 5424 CEF / Splunk HEC / Datadog) ====================
	// Viewer 403 RBAC 守卫
	if code, _, _ := doJSON("GET", "/api/v1/siem/config", viewerTok, nil); code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer reading SIEM config, got %d", code)
	}
	if code, _, _ := doJSON("POST", "/api/v1/siem/test", viewerTok, nil); code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer testing SIEM, got %d", code)
	}

	// 启动真实 TCP Syslog 监听端
	syslogLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen syslog tcp: %v", err)
	}
	defer syslogLn.Close()
	var syslogMu sync.Mutex
	var syslogLines []string
	go func() {
		for {
			c, err := syslogLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				sc := bufio.NewScanner(conn)
				for sc.Scan() {
					syslogMu.Lock()
					syslogLines = append(syslogLines, sc.Text())
					syslogMu.Unlock()
				}
			}(c)
		}
	}()

	// 保存 SIEM 三通道配置（含加密存储 Splunk Token & Datadog API Key）
	siemPutCode, siemPutRaw, _ := doJSON("PUT", "/api/v1/siem/config", adminTok, map[string]any{
		"syslog": map[string]any{
			"enabled":      true,
			"protocol":     "tcp",
			"address":      syslogLn.Addr().String(),
			"format":       "cef",
			"min_severity": "LOW",
		},
		"splunk": map[string]any{
			"enabled":      true,
			"endpoint":     mockSaaS.URL + "/splunk/hec",
			"token":        "splunk-hec-secret-123",
			"index":        "security_audit",
			"source":       "op-audit",
			"sourcetype":   "op_audit:security",
			"min_severity": "LOW",
		},
		"datadog": map[string]any{
			"enabled":      true,
			"site":         "custom",
			"endpoint":     mockSaaS.URL + "/datadog/logs",
			"api_key":      "dd-api-secret-456",
			"service":      "op-audit-prod",
			"env":          "prod",
			"tags":         "team:secops",
			"min_severity": "LOW",
		},
	})
	if siemPutCode != http.StatusOK {
		t.Fatalf("save SIEM config failed (%d): %s", siemPutCode, siemPutRaw)
	}

	// 验证 GET /api/v1/siem/config 脱敏不回传明文 Token / API Key
	siemGetCode, siemGetRaw, siemGetOut := doJSON("GET", "/api/v1/siem/config", adminTok, nil)
	if siemGetCode != http.StatusOK {
		t.Fatalf("get SIEM config failed: %d", siemGetCode)
	}
	if strings.Contains(siemGetRaw, "splunk-hec-secret-123") || strings.Contains(siemGetRaw, "dd-api-secret-456") {
		t.Fatalf("SIEM config GET leaked plaintext secrets: %s", siemGetRaw)
	}
	if siemGetOut["prometheus_token_required"] != true {
		t.Fatalf("expected prometheus_token_required=true, got %v", siemGetOut["prometheus_token_required"])
	}

	// 执行 POST /api/v1/siem/test 实时连通性测试
	siemTestCode, siemTestRaw, siemTestOut := doJSON("POST", "/api/v1/siem/test", adminTok, nil)
	if siemTestCode != http.StatusOK {
		t.Fatalf("POST /api/v1/siem/test failed (%d): %s", siemTestCode, siemTestRaw)
	}
	resMap := siemTestOut["results"].(map[string]any)
	for _, sink := range []string{"syslog", "splunk", "datadog"} {
		sr := resMap[sink].(map[string]any)
		if sr["enabled"] != true || sr["ok"] != true {
			t.Fatalf("expected SIEM sink %s test ok=true, got %+v", sink, sr)
		}
	}

	// 触发真实 AuditEvent（带 CEF 注入字符 '|' '=' '\r\n'），验证异步自动双写 Notify + SIEM + CEF 转义
	webSrv.NotifyAuditEvent(&store.AuditEvent{
		EventType:  "BLOCKED",
		Severity:   "CRITICAL",
		Source:     "lsm:bprm_check_security",
		RuleID:     "CMD-RM-ROOT|INJ",
		Hostname:   "prod-db-01\r\nBcc: evil@attacker.com",
		Username:   "mallory",
		Binary:     "rm",
		Target:     "/etc/shadow=1\nfake=2",
		OccurredAt: time.Now(),
	})

	// 等待异步 worker 投递完成
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		syslogMu.Lock()
		nSys := len(syslogLines)
		syslogMu.Unlock()
		hookMu.Lock()
		nSplunk := len(splunkPayloads)
		nDD := len(ddPayloads)
		hookMu.Unlock()
		if nSys >= 2 && nSplunk >= 2 && nDD >= 2 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}

	syslogMu.Lock()
	if len(syslogLines) < 2 {
		t.Fatalf("expected >=2 Syslog RFC 5424 CEF lines, got %d", len(syslogLines))
	}
	lastSyslog := syslogLines[len(syslogLines)-1]
	syslogMu.Unlock()
	if !strings.Contains(lastSyslog, "CEF:0|OpAudit|OpAudit|") {
		t.Fatalf("expected CEF header in syslog line, got: %s", lastSyslog)
	}
	if !strings.Contains(lastSyslog, `CMD-RM-ROOT\|INJ`) || !strings.Contains(lastSyslog, `/etc/shadow\=1`) {
		t.Fatalf("expected CEF pipe/equals escaping in syslog line, got: %s", lastSyslog)
	}

	hookMu.Lock()
	if splunkAuthHeader != "Splunk splunk-hec-secret-123" {
		t.Fatalf("unexpected Splunk auth header: %q", splunkAuthHeader)
	}
	if ddAPIKeyHeader != "dd-api-secret-456" {
		t.Fatalf("unexpected Datadog DD-API-KEY header: %q", ddAPIKeyHeader)
	}
	if len(splunkPayloads) < 2 || len(ddPayloads) < 2 {
		t.Fatalf("expected >=2 Splunk & Datadog deliveries (test + live event), got splunk=%d dd=%d", len(splunkPayloads), len(ddPayloads))
	}
	hookMu.Unlock()

	// 验证 SMTP 头部防 CRLF 注入（主机名里的 \r\nBcc: 在邮件头区域必须被压平，绝不能成为独立 Bcc: 邮件头）
	smtpMsgs = getSMTPMsgs()
	if len(smtpMsgs) >= 2 {
		headersOnly, _, _ := strings.Cut(smtpMsgs[1].Data, "\r\n\r\n")
		if strings.Contains(headersOnly, "\r\nBcc:") || strings.Contains(headersOnly, "\nBcc:") {
			t.Fatalf("SMTP header CRLF injection not sanitized! headers=%q", headersOnly)
		}
	}

	// ==================== 3. Prometheus /metrics 鉴权与指标输出 E2E ====================
	// 3a. 无 Token 远端请求 -> 401
	rec := httptest.NewRecorder()
	reqNoAuth := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	reqNoAuth.RemoteAddr = "203.0.113.5:43210"
	webSrv.Engine().ServeHTTP(rec, reqNoAuth)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauthenticated /metrics, got %d", rec.Code)
	}

	// 3b. 错误 Token -> 401
	recBad := httptest.NewRecorder()
	reqBad := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	reqBad.RemoteAddr = "127.0.0.1:43210"
	reqBad.Header.Set("Authorization", "Bearer wrong-token")
	webSrv.Engine().ServeHTTP(recBad, reqBad)
	if recBad.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on wrong MetricsToken even from loopback, got %d", recBad.Code)
	}

	// 3c. 正确 MetricsToken -> 200 & 校验核心 Prometheus 指标行
	recOK := httptest.NewRecorder()
	reqOK := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	reqOK.RemoteAddr = "10.0.0.8:43210"
	reqOK.Header.Set("Authorization", "Bearer "+promToken)
	webSrv.Engine().ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusOK {
		t.Fatalf("expected 200 on valid MetricsToken, got %d", recOK.Code)
	}
	if ct := recOK.Header().Get("Content-Type"); !strings.Contains(ct, "text/plain; version=0.0.4") {
		t.Fatalf("unexpected Prometheus Content-Type: %q", ct)
	}
	metricsBody := recOK.Body.String()
	for _, wantMetric := range []string{
		"op_audit_info{",
		"op_audit_uptime_seconds ",
		"op_audit_agents_total ",
		"op_audit_search_indexed_recordings ",
		`op_audit_siem_exported_total{sink="syslog",status="ok"} `,
		`op_audit_siem_exported_total{sink="splunk",status="ok"} `,
		`op_audit_siem_exported_total{sink="datadog",status="ok"} `,
		`op_audit_notify_sent_total{channel="slack",status="ok"} `,
		`op_audit_notify_sent_total{channel="pagerduty",status="ok"} `,
	} {
		if !strings.Contains(metricsBody, wantMetric) {
			t.Fatalf("missing Prometheus metric %q in /metrics output:\n%s", wantMetric, metricsBody)
		}
	}

	// 3d. 未配置 MetricsToken 时：伪造 X-Forwarded-For: 127.0.0.1 的远端请求仍应被拒绝 (401)，真实本机 127.0.0.1 放行 (200)
	webSrvNoTok := web.NewServer(web.ServerOptions{
		Store:      st,
		RulesPath:  rulesPath,
		RecordsDir: recordsDir,
		JWTSecret:  "western-saas-e2e-jwt-secret-0123456789",
	})
	defer webSrvNoTok.Close()

	recSpoof := httptest.NewRecorder()
	reqSpoof := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	reqSpoof.RemoteAddr = "198.51.100.7:5000"
	reqSpoof.Header.Set("X-Forwarded-For", "127.0.0.1")
	webSrvNoTok.Engine().ServeHTTP(recSpoof, reqSpoof)
	if recSpoof.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when spoofing X-Forwarded-For=127.0.0.1, got %d", recSpoof.Code)
	}

	recLocal := httptest.NewRecorder()
	reqLocal := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	reqLocal.RemoteAddr = "127.0.0.1:5000"
	webSrvNoTok.Engine().ServeHTTP(recLocal, reqLocal)
	if recLocal.Code != http.StatusOK {
		t.Fatalf("expected 200 on real loopback /metrics without MetricsToken, got %d", recLocal.Code)
	}

	// ==================== 4. OIDC Okta 模板 + 多管理员组匹配 + 自动同步 RBAC 用户组 E2E ====================
	var idpURL string
	mockIdP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":                 idpURL,
				"authorization_endpoint": idpURL + "/oauth2/v1/authorize",
				"token_endpoint":         idpURL + "/oauth2/v1/token",
				"userinfo_endpoint":      idpURL + "/oauth2/v1/userinfo",
			})
		case "/oauth2/v1/token":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "mock-okta-access-token",
				"token_type":   "Bearer",
			})
		case "/oauth2/v1/userinfo":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"sub":                "00u123456789",
				"preferred_username": "alice.sre",
				"name":               "Alice SRE",
				"email":              "alice.sre@corp.com",
				"groups":             []string{"secops-admins", "sre-prod", "k8s-readonly"},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer mockIdP.Close()
	idpURL = mockIdP.URL

	// 配置 Okta 预设 + 逗号分隔管理员组 + sync_groups=true
	oidcSaveCode, oidcSaveRaw, _ := doJSON("PUT", "/api/v1/auth/security-settings", adminTok, map[string]any{
		"oidc": map[string]any{
			"enabled":           true,
			"provider_preset":   "okta",
			"provider_name":     "Sign in with Okta",
			"issuer_url":        idpURL,
			"client_id":         "okta-client-id-01",
			"client_secret":     "okta-secret-super-sensitive",
			"scopes":            "openid profile email groups",
			"username_claim":    "preferred_username",
			"display_claim":     "name",
			"admin_group_claim": "groups",
			"admin_group_value": "platform-owners, secops-admins",
			"sync_groups":       true,
		},
	})
	if oidcSaveCode != http.StatusOK {
		t.Fatalf("save Okta OIDC config failed (%d): %s", oidcSaveCode, oidcSaveRaw)
	}

	// 启动 OIDC 登录并获取一次性 state
	_, _, loginInit := doJSON("GET", "/api/v1/auth/oidc/login?mode=json", "", nil)
	state, _ := loginInit["state"].(string)
	if state == "" {
		t.Fatalf("expected non-empty OIDC state, got %+v", loginInit)
	}

	// 模拟 IdP 回调
	noRedirect := &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error { return http.ErrUseLastResponse },
	}
	cbResp, err := noRedirect.Get(fmt.Sprintf("%s/api/v1/auth/oidc/callback?state=%s&code=okta-auth-code", httpSrv.URL, url.QueryEscape(state)))
	if err != nil {
		t.Fatalf("oidc callback: %v", err)
	}
	defer cbResp.Body.Close()
	loc := cbResp.Header.Get("Location")
	uLoc, _ := url.Parse(loc)
	ssoCode := uLoc.Query().Get("sso_code")
	if ssoCode == "" {
		t.Fatalf("expected sso_code redirect, got Location=%q", loc)
	}

	// 用一次性交换码换取 JWT，确认 alice.sre 已提升为 admin
	exCode, exRaw, exOut := doJSON("POST", "/api/v1/auth/sso/exchange", "", map[string]string{"code": ssoCode})
	if exCode != http.StatusOK {
		t.Fatalf("sso exchange failed (%d): %s", exCode, exRaw)
	}
	aliceUser := exOut["user"].(map[string]any)
	if aliceUser["username"] != "alice.sre" || aliceUser["role"] != "admin" {
		t.Fatalf("expected alice.sre promoted to admin via comma-separated admin_group_value, got %+v", aliceUser)
	}
	aliceID := int(aliceUser["id"].(float64))

	// 验证 IdP groups 已被自动同步为平台 RBAC UserGroup，且包含 alice.sre
	grpCode, grpRaw, grpOut := doJSON("GET", "/api/v1/rbac/groups", adminTok, nil)
	if grpCode != http.StatusOK {
		t.Fatalf("list rbac groups failed (%d): %s", grpCode, grpRaw)
	}
	items := grpOut["items"].([]any)
	foundGroups := map[string]bool{}
	for _, rawItem := range items {
		g := rawItem.(map[string]any)
		gName := g["name"].(string)
		for _, mid := range g["member_ids"].([]any) {
			if int(mid.(float64)) == aliceID {
				foundGroups[gName] = true
			}
		}
	}
	for _, wantGrp := range []string{"secops-admins", "sre-prod", "k8s-readonly"} {
		if !foundGroups[wantGrp] {
			t.Fatalf("expected OIDC auto-synced group %q to contain alice.sre (id=%d), got groups=%+v", wantGrp, aliceID, foundGroups)
		}
	}
}
