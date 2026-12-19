package siem

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"op-audit/internal/notify"
	"op-audit/internal/security"
	"op-audit/internal/store"
)

type SinkCounters struct {
	OK    int64
	Error int64
}

type SinkTestResult struct {
	Enabled   bool   `json:"enabled"`
	OK        bool   `json:"ok"`
	Error     string `json:"error,omitempty"`
	LatencyMs int64  `json:"latency_ms"`
}

// Exporter 异步无阻塞企业 SIEM 导出器（支持 Syslog RFC 5424 CEF/JSON、Splunk HEC、Datadog Logs API）
type Exporter struct {
	store    *store.Store
	hostname string
	ch       chan notify.AlertMessage
	stopCh   chan struct{}
	once     sync.Once

	statMu sync.RWMutex
	stats  map[string]*SinkCounters
}

func NewExporter(st *store.Store) *Exporter {
	host, _ := os.Hostname()
	if host == "" {
		host = "op-audit"
	}
	e := &Exporter{
		store:    st,
		hostname: host,
		ch:       make(chan notify.AlertMessage, 512),
		stopCh:   make(chan struct{}),
		stats: map[string]*SinkCounters{
			"syslog":  {},
			"splunk":  {},
			"datadog": {},
		},
	}
	for i := 0; i < 2; i++ {
		go e.worker()
	}
	return e
}

func (e *Exporter) Close() {
	if e == nil {
		return
	}
	e.once.Do(func() {
		close(e.stopCh)
	})
}

func (e *Exporter) Enqueue(msg notify.AlertMessage) {
	if e == nil || e.store == nil {
		return
	}
	if msg.OccurredAt.IsZero() {
		msg.OccurredAt = time.Now()
	}
	select {
	case e.ch <- msg:
	default:
		log.Printf("[SIEM WARN] export queue full, dropping event rule=%s host=%s", msg.RuleID, msg.Hostname)
	}
}

func (e *Exporter) StatsSnapshot() map[string]SinkCounters {
	out := make(map[string]SinkCounters)
	if e == nil {
		return out
	}
	e.statMu.RLock()
	for k, v := range e.stats {
		out[k] = *v
	}
	e.statMu.RUnlock()
	return out
}

func (e *Exporter) inc(sink string, ok bool) {
	e.statMu.Lock()
	c, exists := e.stats[sink]
	if !exists {
		c = &SinkCounters{}
		e.stats[sink] = c
	}
	if ok {
		c.OK++
	} else {
		c.Error++
	}
	e.statMu.Unlock()
}

func (e *Exporter) worker() {
	for {
		select {
		case <-e.stopCh:
			return
		case msg := <-e.ch:
			e.exportOne(msg)
		}
	}
}

func (e *Exporter) exportOne(msg notify.AlertMessage) {
	cfg := e.store.GetSIEMConfig()
	if !cfg.Syslog.Enabled && !cfg.Splunk.Enabled && !cfg.Datadog.Enabled {
		return
	}
	vKey, _ := e.store.GetOrCreateSSHVaultKey()

	if cfg.Syslog.Enabled && sevRank(msg.Severity) >= sevRank(cfg.Syslog.MinSeverity) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		err := e.SendSyslog(ctx, cfg.Syslog, msg)
		cancel()
		e.inc("syslog", err == nil)
	}
	if cfg.Splunk.Enabled && sevRank(msg.Severity) >= sevRank(cfg.Splunk.MinSeverity) {
		tok, _ := security.DecryptSecret(vKey, cfg.Splunk.TokenEnc)
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		err := e.SendSplunkHEC(ctx, cfg.Splunk, tok, msg)
		cancel()
		e.inc("splunk", err == nil)
	}
	if cfg.Datadog.Enabled && sevRank(msg.Severity) >= sevRank(cfg.Datadog.MinSeverity) {
		apiKey, _ := security.DecryptSecret(vKey, cfg.Datadog.APIKeyEnc)
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		err := e.SendDatadog(ctx, cfg.Datadog, apiKey, msg)
		cancel()
		e.inc("datadog", err == nil)
	}
}

// TestAll 向全部已启用的 SIEM 后端发送测试探针事件并返回各通道结果与延迟
func (e *Exporter) TestAll(ctx context.Context) map[string]SinkTestResult {
	cfg := e.store.GetSIEMConfig()
	vKey, _ := e.store.GetOrCreateSSHVaultKey()
	sample := notify.AlertMessage{
		EventType:  "ALERT",
		Severity:   "LOW",
		Source:     "siem_self_test",
		RuleID:     "SIEM_CONNECTIVITY_TEST",
		Hostname:   e.hostname,
		HostIP:     "127.0.0.1",
		Username:   "admin",
		Binary:     "op-audit",
		Target:     "/health/siem",
		Detail:     "OpAudit SIEM connectivity verification event",
		OccurredAt: time.Now(),
	}

	results := map[string]SinkTestResult{
		"syslog":  {Enabled: cfg.Syslog.Enabled},
		"splunk":  {Enabled: cfg.Splunk.Enabled},
		"datadog": {Enabled: cfg.Datadog.Enabled},
	}

	if cfg.Syslog.Enabled {
		t0 := time.Now()
		err := e.SendSyslog(ctx, cfg.Syslog, sample)
		r := SinkTestResult{Enabled: true, OK: err == nil, LatencyMs: time.Since(t0).Milliseconds()}
		if err != nil {
			r.Error = err.Error()
		}
		results["syslog"] = r
	}
	if cfg.Splunk.Enabled {
		t0 := time.Now()
		tok, _ := security.DecryptSecret(vKey, cfg.Splunk.TokenEnc)
		err := e.SendSplunkHEC(ctx, cfg.Splunk, tok, sample)
		r := SinkTestResult{Enabled: true, OK: err == nil, LatencyMs: time.Since(t0).Milliseconds()}
		if err != nil {
			r.Error = err.Error()
		}
		results["splunk"] = r
	}
	if cfg.Datadog.Enabled {
		t0 := time.Now()
		apiKey, _ := security.DecryptSecret(vKey, cfg.Datadog.APIKeyEnc)
		err := e.SendDatadog(ctx, cfg.Datadog, apiKey, sample)
		r := SinkTestResult{Enabled: true, OK: err == nil, LatencyMs: time.Since(t0).Milliseconds()}
		if err != nil {
			r.Error = err.Error()
		}
		results["datadog"] = r
	}
	return results
}

// FormatCEF 生成符合 ArcSight CEF:0 规范的事件串（严格转义 | \ = 与换行符，防 CEF 日志注入）
func FormatCEF(msg notify.AlertMessage) string {
	ruleID := cefEscapeHeader(nonEmpty(msg.RuleID, "GENERIC"))
	name := cefEscapeHeader(nonEmpty(msg.EventType, "ALERT"))
	sev := cefSeverity(msg.Severity, msg.EventType)

	ext := []string{
		fmt.Sprintf("rt=%d", msg.OccurredAt.UnixMilli()),
		"shost=" + cefEscapeExt(nonEmpty(msg.Hostname, "-")),
		"src=" + cefEscapeExt(nonEmpty(msg.HostIP, "-")),
		"suser=" + cefEscapeExt(nonEmpty(msg.Username, "-")),
		"act=" + cefEscapeExt(nonEmpty(msg.EventType, "ALERT")),
		"cs1Label=Source",
		"cs1=" + cefEscapeExt(nonEmpty(msg.Source, "op-audit")),
		"cs2Label=Severity",
		"cs2=" + cefEscapeExt(nonEmpty(msg.Severity, "LOW")),
	}
	if msg.Binary != "" {
		ext = append(ext, "fname="+cefEscapeExt(msg.Binary))
	}
	if msg.Target != "" {
		ext = append(ext, "filePath="+cefEscapeExt(msg.Target))
	}
	if msg.Detail != "" {
		ext = append(ext, "msg="+cefEscapeExt(msg.Detail))
	}
	return fmt.Sprintf("CEF:0|OpAudit|OpAudit|3.0|%s|%s|%d|%s", ruleID, name, sev, strings.Join(ext, " "))
}

// FormatRFC5424 生成标准 Syslog RFC 5424 报文（兼容 QRadar / Microsoft Sentinel / ArcSight / Graylog）
func FormatRFC5424(serverHost string, format string, msg notify.AlertMessage) string {
	// facility=10 (authpriv) * 8 + syslog severity
	pri := 10*8 + syslogSeverity(msg.Severity, msg.EventType)
	host := sanitizeSyslogToken(nonEmpty(msg.Hostname, serverHost))
	msgID := sanitizeSyslogToken(nonEmpty(msg.RuleID, "OPAUDIT"))
	ts := msg.OccurredAt.UTC().Format(time.RFC3339Nano)

	var body string
	if strings.EqualFold(strings.TrimSpace(format), "json") {
		raw, _ := json.Marshal(msg)
		body = string(raw)
	} else {
		body = FormatCEF(msg)
	}
	body = strings.NewReplacer("\r", " ", "\n", " ").Replace(body)
	return fmt.Sprintf("<%d>1 %s %s op-audit %d %s - %s\n", pri, ts, host, os.Getpid(), msgID, body)
}

func (e *Exporter) SendSyslog(ctx context.Context, cfg store.SIEMSyslogConfig, msg notify.AlertMessage) error {
	addr := strings.TrimSpace(cfg.Address)
	if addr == "" {
		return fmt.Errorf("syslog address is required")
	}
	proto := strings.ToLower(strings.TrimSpace(cfg.Protocol))
	if proto == "" {
		proto = "tcp"
	}
	wire := FormatRFC5424(e.hostname, cfg.Format, msg)
	dialer := &net.Dialer{Timeout: 4 * time.Second}

	var conn net.Conn
	var err error
	switch proto {
	case "udp":
		conn, err = dialer.DialContext(ctx, "udp", addr)
	case "tls":
		host, _, _ := net.SplitHostPort(addr)
		rawConn, dErr := dialer.DialContext(ctx, "tcp", addr)
		if dErr != nil {
			return fmt.Errorf("dial syslog tls %s: %w", addr, dErr)
		}
		tConn := tls.Client(rawConn, &tls.Config{
			ServerName:         host,
			InsecureSkipVerify: cfg.SkipTLSVerify, //nolint:gosec
		})
		if hErr := tConn.HandshakeContext(ctx); hErr != nil {
			_ = rawConn.Close()
			return fmt.Errorf("syslog tls handshake: %w", hErr)
		}
		conn = tConn
	default: // tcp
		conn, err = dialer.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return fmt.Errorf("dial syslog %s://%s: %w", proto, addr, err)
	}
	defer conn.Close()
	_ = conn.SetWriteDeadline(time.Now().Add(4 * time.Second))
	_, err = io.WriteString(conn, wire)
	return err
}

func (e *Exporter) SendSplunkHEC(ctx context.Context, cfg store.SIEMSplunkConfig, token string, msg notify.AlertMessage) error {
	endpoint := strings.TrimSpace(cfg.Endpoint)
	if endpoint == "" {
		return fmt.Errorf("splunk HEC endpoint is required")
	}
	if strings.TrimSpace(token) == "" {
		return fmt.Errorf("splunk HEC token is required")
	}
	bodyMap := map[string]any{
		"time":       float64(msg.OccurredAt.UnixNano()) / 1e9,
		"host":       nonEmpty(msg.Hostname, e.hostname),
		"source":     nonEmpty(cfg.Source, "op-audit"),
		"sourcetype": nonEmpty(cfg.Sourcetype, "op_audit:security"),
		"event":      msg,
	}
	if idx := strings.TrimSpace(cfg.Index); idx != "" {
		bodyMap["index"] = idx
	}
	raw, _ := json.Marshal(bodyMap)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Splunk "+strings.TrimSpace(token))
	req.Header.Set("Content-Type", "application/json")

	cli := &http.Client{
		Timeout: 6 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: cfg.SkipTLSVerify}, //nolint:gosec
		},
	}
	resp, err := cli.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("Splunk HEC HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}
	return nil
}

func ResolveDatadogEndpoint(cfg store.SIEMDatadogConfig) string {
	if custom := strings.TrimSpace(cfg.Endpoint); custom != "" {
		return custom
	}
	site := strings.TrimSpace(cfg.Site)
	if site == "" || site == "custom" {
		site = "datadoghq.com"
	}
	return fmt.Sprintf("https://http-intake.logs.%s/api/v2/logs", site)
}

func (e *Exporter) SendDatadog(ctx context.Context, cfg store.SIEMDatadogConfig, apiKey string, msg notify.AlertMessage) error {
	if strings.TrimSpace(apiKey) == "" {
		return fmt.Errorf("datadog API key is required")
	}
	endpoint := ResolveDatadogEndpoint(cfg)

	tags := []string{
		"env:" + nonEmpty(cfg.Env, "prod"),
		"severity:" + strings.ToLower(nonEmpty(msg.Severity, "low")),
		"event_type:" + strings.ToLower(nonEmpty(msg.EventType, "alert")),
	}
	if extra := strings.TrimSpace(cfg.Tags); extra != "" {
		tags = append(tags, extra)
	}

	entry := map[string]any{
		"ddsource":   "op-audit",
		"service":    nonEmpty(cfg.Service, "op-audit"),
		"hostname":   nonEmpty(msg.Hostname, e.hostname),
		"ddtags":     strings.Join(tags, ","),
		"status":     datadogStatus(msg.Severity, msg.EventType),
		"message":    fmt.Sprintf("[%s/%s] rule=%s user=%s host=%s binary=%s target=%s", msg.EventType, msg.Severity, msg.RuleID, msg.Username, msg.Hostname, msg.Binary, msg.Target),
		"op_audit":   msg,
		"timestamp":  msg.OccurredAt.UnixMilli(),
	}
	raw, _ := json.Marshal([]any{entry})

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("DD-API-KEY", strings.TrimSpace(apiKey))
	req.Header.Set("Content-Type", "application/json")

	cli := &http.Client{Timeout: 6 * time.Second}
	resp, err := cli.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("Datadog HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}
	return nil
}

func cefEscapeHeader(s string) string {
	s = strings.NewReplacer(`\`, `\\`, `|`, `\|`, "\r", " ", "\n", " ").Replace(s)
	return strings.TrimSpace(s)
}

func cefEscapeExt(s string) string {
	s = strings.NewReplacer(`\`, `\\`, `=`, `\=`, "\r", " ", "\n", " ").Replace(s)
	return strings.TrimSpace(s)
}

func sanitizeSyslogToken(s string) string {
	s = strings.NewReplacer(" ", "_", "\t", "_", "\r", "", "\n", "").Replace(strings.TrimSpace(s))
	if s == "" {
		return "-"
	}
	return s
}

func nonEmpty(s, def string) string {
	if strings.TrimSpace(s) == "" {
		return def
	}
	return strings.TrimSpace(s)
}

func sevRank(s string) int {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "CRITICAL":
		return 4
	case "HIGH":
		return 3
	case "MEDIUM":
		return 2
	case "LOW":
		return 1
	default:
		return 0
	}
}

func cefSeverity(sev, evType string) int {
	if evType == "BLOCKED" || strings.EqualFold(sev, "CRITICAL") {
		return 10
	}
	switch strings.ToUpper(strings.TrimSpace(sev)) {
	case "HIGH":
		return 8
	case "MEDIUM":
		return 5
	default:
		return 3
	}
}

func syslogSeverity(sev, evType string) int {
	if evType == "BLOCKED" || strings.EqualFold(sev, "CRITICAL") {
		return 2 // crit
	}
	switch strings.ToUpper(strings.TrimSpace(sev)) {
	case "HIGH":
		return 3 // err
	case "MEDIUM":
		return 4 // warning
	default:
		return 6 // info
	}
}

func datadogStatus(sev, evType string) string {
	if evType == "BLOCKED" || strings.EqualFold(sev, "CRITICAL") {
		return "critical"
	}
	switch strings.ToUpper(strings.TrimSpace(sev)) {
	case "HIGH":
		return "error"
	case "MEDIUM":
		return "warn"
	default:
		return "info"
	}
}
