package agentclient

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"op-audit/internal/rules"
	"op-audit/internal/store"
	"op-audit/internal/tunnel"
)

const AgentVersion = "3.0.0"

type RuntimeSnapshot struct {
	LSMMode          string
	LSMExecActive    bool
	LSMVFSActive     bool
	LSMScope         string
	AttachedHooks    []string
	RecordingEnabled bool
	ActiveSessions   int
}

type Options struct {
	ServerURL        string
	EnrollToken      string
	AgentID          string
	GroupName        string
	SpoolDir         string
	RulesCachePath   string
	KeepLocalRecords bool
	TLSSkipVerify    bool
	CACertPath       string
	HeartbeatSec     int
	StatusProvider   func() RuntimeSnapshot
	OnApplyRules     func(cfg *rules.RuleConfig) error
}

type Client struct {
	opts       Options
	httpClient *http.Client
	tlsCfg     *tls.Config
	agentID    string
	hostname   string
	localIP    string
	osInfo     string
	kernelVer  string

	mu           sync.RWMutex
	agentToken   string
	rulesVersion int64

	eventCh   chan store.AuditEvent
	sessionCh chan store.TTYSession
	uploadCh  chan uploadTask

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

type uploadTask struct {
	SessionUID string `json:"session_uid"`
	FilePath   string `json:"file_path"`
}

type persistedCred struct {
	AgentID      string `json:"agent_id"`
	AgentToken   string `json:"agent_token"`
	RulesVersion int64  `json:"rules_version"`
}

func New(opts Options) (*Client, error) {
	opts.ServerURL = strings.TrimRight(strings.TrimSpace(opts.ServerURL), "/")
	if opts.ServerURL == "" {
		return nil, errors.New("server-url is required")
	}
	if opts.SpoolDir == "" {
		opts.SpoolDir = "./spool"
	}
	if opts.GroupName == "" {
		opts.GroupName = "default"
	}
	if opts.HeartbeatSec <= 0 {
		opts.HeartbeatSec = 15
	}

	for _, sub := range []string{"", "events", "sessions", "uploads"} {
		if err := os.MkdirAll(filepath.Join(opts.SpoolDir, sub), 0750); err != nil {
			return nil, fmt.Errorf("mkdir spool dir: %w", err)
		}
	}

	tlsCfg := &tls.Config{
		InsecureSkipVerify: opts.TLSSkipVerify,
	}
	if opts.CACertPath != "" {
		caPEM, err := os.ReadFile(opts.CACertPath)
		if err != nil {
			return nil, fmt.Errorf("read ca cert %s: %w", opts.CACertPath, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, fmt.Errorf("invalid ca cert PEM: %s", opts.CACertPath)
		}
		tlsCfg.RootCAs = pool
	}

	transport := &http.Transport{
		TLSClientConfig:     tlsCfg,
		MaxIdleConns:        16,
		MaxIdleConnsPerHost: 8,
		IdleConnTimeout:     60 * time.Second,
	}

	hostname, _ := os.Hostname()
	if hostname == "" {
		hostname = "unknown-host"
	}
	agentID := resolveAgentID(opts.AgentID, hostname, opts.SpoolDir)

	ctx, cancel := context.WithCancel(context.Background())
	c := &Client{
		opts: opts,
		httpClient: &http.Client{
			Transport: transport,
			Timeout:   30 * time.Second,
		},
		tlsCfg: tlsCfg,
		agentID:   agentID,
		hostname:  hostname,
		localIP:   detectOutboundIP(opts.ServerURL),
		osInfo:    detectOSPrettyName(),
		kernelVer: detectKernelRelease(),
		eventCh:   make(chan store.AuditEvent, 512),
		sessionCh: make(chan store.TTYSession, 128),
		uploadCh:  make(chan uploadTask, 128),
		ctx:       ctx,
		cancel:    cancel,
	}
	c.loadPersistedCred()
	return c, nil
}

func (c *Client) AgentID() string  { return c.agentID }
func (c *Client) Hostname() string { return c.hostname }
func (c *Client) LocalIP() string  { return c.localIP }

func (c *Client) RulesVersion() int64 {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.rulesVersion
}

func (c *Client) Start() {
	// 首次尝试同步注册（失败也不阻塞本地 eBPF 保护，后台心跳循环自动重试）
	if err := c.ensureRegistered(c.ctx); err != nil {
		log.Printf("[AGENT-CLIENT WARN] initial register failed (will retry in background): %v", err)
	} else {
		// 注册成功后如中心有更新策略立即拉取一次
		c.syncRulesIfNeeded(c.ctx, 0)
	}

	c.wg.Add(5)
	go c.heartbeatLoop()
	go c.eventLoop()
	go c.sessionLoop()
	go c.uploadLoop()
	go c.tunnelLoop()
}

func (c *Client) tunnelLoop() {
	defer c.wg.Done()
	backoff := 3 * time.Second
	for {
		if c.ctx.Err() != nil {
			return
		}
		if err := c.ensureRegistered(c.ctx); err != nil {
			select {
			case <-c.ctx.Done():
				return
			case <-time.After(backoff):
			}
			continue
		}
		c.mu.RLock()
		tok := c.agentToken
		c.mu.RUnlock()
		if tok == "" {
			select {
			case <-c.ctx.Done():
				return
			case <-time.After(3 * time.Second):
			}
			continue
		}

		start := time.Now()
		err := tunnel.RunAgentTunnel(c.ctx, c.opts.ServerURL, c.agentID, tok, c.tlsCfg)
		if c.ctx.Err() != nil {
			return
		}
		if time.Since(start) > 30*time.Second {
			backoff = 3 * time.Second
		} else if backoff < 30*time.Second {
			backoff = backoff * 2
			if backoff > 30*time.Second {
				backoff = 30 * time.Second
			}
		}
		if err != nil {
			log.Printf("[AGENT-TUNNEL WARN] disconnected (retry in %v): %v", backoff, err)
		}
		select {
		case <-c.ctx.Done():
			return
		case <-time.After(backoff):
		}
	}
}

func (c *Client) Close() {
	c.cancel()
	done := make(chan struct{})
	go func() {
		c.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		log.Printf("[AGENT-CLIENT WARN] shutdown drain timed out; pending items preserved in spool %s", c.opts.SpoolDir)
	}
}

func (c *Client) EnqueueEvent(ev store.AuditEvent) {
	ev.AgentID = c.agentID
	if ev.Hostname == "" {
		ev.Hostname = c.hostname
	}
	if ev.HostIP == "" {
		ev.HostIP = c.localIP
	}
	if ev.EventUID == "" {
		rnd, _ := store.RandomHex(6)
		ev.EventUID = fmt.Sprintf("%s-%d-%s", c.agentID, time.Now().UnixNano(), rnd)
	}
	select {
	case c.eventCh <- ev:
	default:
		c.spoolEvents([]store.AuditEvent{ev})
	}
}

func (c *Client) EnqueueSessionUpsert(sess store.TTYSession) {
	sess.AgentID = c.agentID
	if sess.Hostname == "" {
		sess.Hostname = c.hostname
	}
	if sess.HostIP == "" {
		sess.HostIP = c.localIP
	}
	select {
	case c.sessionCh <- sess:
	default:
		c.spoolSession(sess)
	}
}

func (c *Client) EnqueueRecordingUpload(sessionUID, filePath string) {
	task := uploadTask{SessionUID: sessionUID, FilePath: filePath}
	c.writeUploadSpool(task)
	select {
	case c.uploadCh <- task:
	default:
	}
}

// ==================== 节点注册、心跳与策略拉取 ====================

func (c *Client) credPath() string {
	return filepath.Join(c.opts.SpoolDir, "agent_cred.json")
}

func (c *Client) loadPersistedCred() {
	data, err := os.ReadFile(c.credPath())
	if err != nil {
		return
	}
	var cred persistedCred
	if json.Unmarshal(data, &cred) == nil && cred.AgentID == c.agentID && cred.AgentToken != "" {
		c.mu.Lock()
		c.agentToken = cred.AgentToken
		c.rulesVersion = cred.RulesVersion
		c.mu.Unlock()
	}
}

func (c *Client) savePersistedCred() {
	c.mu.RLock()
	cred := persistedCred{
		AgentID:      c.agentID,
		AgentToken:   c.agentToken,
		RulesVersion: c.rulesVersion,
	}
	c.mu.RUnlock()
	b, _ := json.MarshalIndent(cred, "", "  ")
	_ = os.WriteFile(c.credPath(), b, 0600)
}

func (c *Client) getToken() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.agentToken
}

func (c *Client) clearToken() {
	c.mu.Lock()
	c.agentToken = ""
	c.mu.Unlock()
}

func (c *Client) snapshot() RuntimeSnapshot {
	if c.opts.StatusProvider != nil {
		return c.opts.StatusProvider()
	}
	return RuntimeSnapshot{}
}

func (c *Client) ensureRegistered(ctx context.Context) error {
	if c.getToken() != "" {
		return nil
	}
	if strings.TrimSpace(c.opts.EnrollToken) == "" {
		return errors.New("enroll-token is empty and no cached agent credential exists")
	}

	snap := c.snapshot()
	body := map[string]any{
		"agent_id":          c.agentID,
		"hostname":          c.hostname,
		"ip":                c.localIP,
		"group_name":        c.opts.GroupName,
		"os_info":           c.osInfo,
		"kernel_version":    c.kernelVer,
		"arch":              runtime.GOARCH,
		"agent_version":     AgentVersion,
		"lsm_mode":          snap.LSMMode,
		"lsm_exec_active":   snap.LSMExecActive,
		"lsm_vfs_active":    snap.LSMVFSActive,
		"lsm_scope":         snap.LSMScope,
		"attached_hooks":    snap.AttachedHooks,
		"recording_enabled": snap.RecordingEnabled,
		"rules_version":     c.RulesVersion(),
	}

	var resp struct {
		AgentID             string `json:"agent_id"`
		AgentToken          string `json:"agent_token"`
		DesiredRulesVersion int64  `json:"desired_rules_version"`
		HeartbeatInterval   int    `json:"heartbeat_interval_sec"`
	}
	status, err := c.doJSON(ctx, http.MethodPost, "/api/v1/agent/register", body, &resp, true)
	if err != nil {
		return fmt.Errorf("register status=%d: %w", status, err)
	}
	if resp.AgentToken == "" {
		return errors.New("empty agent_token in register response")
	}

	c.mu.Lock()
	c.agentToken = resp.AgentToken
	c.mu.Unlock()
	c.savePersistedCred()

	log.Printf("[AGENT-CLIENT] registered with central server %s as agent_id=%s (desired_rules=v%d)",
		c.opts.ServerURL, c.agentID, resp.DesiredRulesVersion)
	return nil
}

func (c *Client) heartbeatLoop() {
	defer c.wg.Done()
	ticker := time.NewTicker(time.Duration(c.opts.HeartbeatSec) * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-c.ctx.Done():
			return
		case <-ticker.C:
			c.sendHeartbeatOnce(c.ctx)
		}
	}
}

func (c *Client) sendHeartbeatOnce(ctx context.Context) {
	if err := c.ensureRegistered(ctx); err != nil {
		return
	}
	snap := c.snapshot()
	body := map[string]any{
		"ip":                c.localIP,
		"lsm_exec_active":   snap.LSMExecActive,
		"lsm_vfs_active":    snap.LSMVFSActive,
		"lsm_scope":         snap.LSMScope,
		"attached_hooks":    snap.AttachedHooks,
		"recording_enabled": snap.RecordingEnabled,
		"rules_version":     c.RulesVersion(),
		"active_sessions":   snap.ActiveSessions,
		"pending_spool":     c.countSpoolItems(),
	}
	var resp struct {
		OK                  bool  `json:"ok"`
		DesiredRulesVersion int64 `json:"desired_rules_version"`
	}
	status, err := c.doJSON(ctx, http.MethodPost, "/api/v1/agent/heartbeat", body, &resp, false)
	if status == http.StatusUnauthorized {
		c.clearToken()
		_ = c.ensureRegistered(ctx)
		return
	}
	if err != nil {
		log.Printf("[AGENT-CLIENT WARN] heartbeat failed: %v", err)
		return
	}
	c.syncRulesIfNeeded(ctx, resp.DesiredRulesVersion)
}

func (c *Client) syncRulesIfNeeded(ctx context.Context, desiredHint int64) {
	if c.opts.OnApplyRules == nil {
		return
	}
	curVer := c.RulesVersion()
	if desiredHint > 0 && desiredHint <= curVer {
		return
	}

	var resp struct {
		Version int64  `json:"version"`
		SHA256  string `json:"sha256"`
		RawYAML string `json:"raw_yaml"`
	}
	status, err := c.doJSON(ctx, http.MethodGet, "/api/v1/agent/rules", nil, &resp, false)
	if status == http.StatusUnauthorized {
		c.clearToken()
		return
	}
	if err != nil || resp.Version <= curVer || strings.TrimSpace(resp.RawYAML) == "" {
		return
	}

	if resp.SHA256 != "" && store.SHA256Hex([]byte(resp.RawYAML)) != strings.ToLower(resp.SHA256) {
		c.sendRuleAck(ctx, resp.Version, false, "sha256 checksum mismatch")
		return
	}

	cfg, err := rules.ParseConfigYAML([]byte(resp.RawYAML))
	if err != nil {
		c.sendRuleAck(ctx, resp.Version, false, "parse yaml failed: "+err.Error())
		return
	}

	if err := c.opts.OnApplyRules(cfg); err != nil {
		c.sendRuleAck(ctx, resp.Version, false, "apply to kernel failed: "+err.Error())
		return
	}

	// 将最新中心策略缓存到本地 rules.yaml，保证离线重启后沿用最新规则
	if c.opts.RulesCachePath != "" {
		tmp := c.opts.RulesCachePath + ".sync.tmp"
		if err := os.WriteFile(tmp, []byte(resp.RawYAML), 0640); err == nil {
			_ = os.Rename(tmp, c.opts.RulesCachePath)
		}
	}

	c.mu.Lock()
	c.rulesVersion = resp.Version
	c.mu.Unlock()
	c.savePersistedCred()

	c.sendRuleAck(ctx, resp.Version, true, "")
	log.Printf("[AGENT-CLIENT] hot-reloaded kernel policy from central server -> v%d", resp.Version)
}

func (c *Client) sendRuleAck(ctx context.Context, version int64, ok bool, errMsg string) {
	_, _ = c.doJSON(ctx, http.MethodPost, "/api/v1/agent/rules/ack", map[string]any{
		"version": version,
		"ok":      ok,
		"error":   errMsg,
	}, nil, false)
}

// ==================== 事件批量上报与断网 Spool 补传 ====================

func (c *Client) eventLoop() {
	defer c.wg.Done()
	flushTicker := time.NewTicker(1500 * time.Millisecond)
	spoolTicker := time.NewTicker(10 * time.Second)
	defer flushTicker.Stop()
	defer spoolTicker.Stop()

	var batch []store.AuditEvent
	flush := func(ctx context.Context) {
		if len(batch) == 0 {
			return
		}
		toSend := batch
		batch = nil
		if !c.sendEventsBatch(ctx, toSend) {
			c.spoolEvents(toSend)
		}
	}

	for {
		select {
		case <-c.ctx.Done():
			for {
				select {
				case ev := <-c.eventCh:
					batch = append(batch, ev)
				default:
					shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
					flush(shutCtx)
					cancel()
					return
				}
			}
		case ev := <-c.eventCh:
			batch = append(batch, ev)
			// 高危阻断事件毫秒级立即上报，普通事件满 50 条批量上报
			if len(batch) >= 50 || ev.EventType == "BLOCKED" || ev.Severity == "CRITICAL" {
				flush(c.ctx)
			}
		case <-flushTicker.C:
			flush(c.ctx)
		case <-spoolTicker.C:
			c.drainEventSpool(c.ctx)
		}
	}
}

func (c *Client) sendEventsBatch(ctx context.Context, events []store.AuditEvent) bool {
	if err := c.ensureRegistered(ctx); err != nil {
		return false
	}
	status, err := c.doJSON(ctx, http.MethodPost, "/api/v1/agent/events/batch", map[string]any{
		"events": events,
	}, nil, false)
	if status == http.StatusUnauthorized {
		c.clearToken()
		return false
	}
	return err == nil
}

func (c *Client) spoolEvents(events []store.AuditEvent) {
	if len(events) == 0 {
		return
	}
	b, err := json.Marshal(events)
	if err != nil {
		return
	}
	rnd, _ := store.RandomHex(4)
	name := fmt.Sprintf("%d_%s.json", time.Now().UnixNano(), rnd)
	_ = os.WriteFile(filepath.Join(c.opts.SpoolDir, "events", name), b, 0640)
}

func (c *Client) drainEventSpool(ctx context.Context) {
	dir := filepath.Join(c.opts.SpoolDir, "events")
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) == 0 {
		return
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".json") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	for _, name := range names {
		p := filepath.Join(dir, name)
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		var events []store.AuditEvent
		if json.Unmarshal(data, &events) != nil || len(events) == 0 {
			_ = os.Remove(p)
			continue
		}
		if !c.sendEventsBatch(ctx, events) {
			return // Server 仍不可达，等待下轮重试
		}
		_ = os.Remove(p)
	}
}

// ==================== 会话元数据上报与断网补传 ====================

func (c *Client) sessionLoop() {
	defer c.wg.Done()
	spoolTicker := time.NewTicker(10 * time.Second)
	defer spoolTicker.Stop()

	for {
		select {
		case <-c.ctx.Done():
			for {
				select {
				case sess := <-c.sessionCh:
					shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
					if !c.sendSessionUpsert(shutCtx, sess) {
						c.spoolSession(sess)
					}
					cancel()
				default:
					return
				}
			}
		case sess := <-c.sessionCh:
			if !c.sendSessionUpsert(c.ctx, sess) {
				c.spoolSession(sess)
			}
		case <-spoolTicker.C:
			c.drainSessionSpool(c.ctx)
		}
	}
}

func (c *Client) sendSessionUpsert(ctx context.Context, sess store.TTYSession) bool {
	if err := c.ensureRegistered(ctx); err != nil {
		return false
	}
	status, err := c.doJSON(ctx, http.MethodPost, "/api/v1/agent/sessions/upsert", sess, nil, false)
	if status == http.StatusUnauthorized {
		c.clearToken()
		return false
	}
	return err == nil
}

func (c *Client) spoolSession(sess store.TTYSession) {
	b, err := json.Marshal(sess)
	if err != nil {
		return
	}
	name := store.SHA256Hex([]byte(sess.SessionUID)) + ".json"
	_ = os.WriteFile(filepath.Join(c.opts.SpoolDir, "sessions", name), b, 0640)
}

func (c *Client) drainSessionSpool(ctx context.Context) {
	dir := filepath.Join(c.opts.SpoolDir, "sessions")
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) == 0 {
		return
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		p := filepath.Join(dir, e.Name())
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		var sess store.TTYSession
		if json.Unmarshal(data, &sess) != nil {
			_ = os.Remove(p)
			continue
		}
		if !c.sendSessionUpsert(ctx, sess) {
			return
		}
		_ = os.Remove(p)
	}
}

// ==================== 归档录像 .cast.gz 自动上传 ====================

func (c *Client) uploadLoop() {
	defer c.wg.Done()
	retryTicker := time.NewTicker(3 * time.Second)
	defer retryTicker.Stop()

	c.drainUploadSpool(c.ctx)

	for {
		select {
		case <-c.ctx.Done():
			shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			c.drainUploadSpool(shutCtx)
			cancel()
			return
		case <-c.uploadCh:
			c.drainUploadSpool(c.ctx)
		case <-retryTicker.C:
			c.drainUploadSpool(c.ctx)
		}
	}
}

func (c *Client) writeUploadSpool(task uploadTask) {
	b, err := json.Marshal(task)
	if err != nil {
		return
	}
	name := store.SHA256Hex([]byte(task.SessionUID)) + ".json"
	_ = os.WriteFile(filepath.Join(c.opts.SpoolDir, "uploads", name), b, 0640)
}

func (c *Client) drainUploadSpool(ctx context.Context) {
	// 先确保待补传的 session 元数据已送达 Server，避免上传录像时返回 404
	c.drainSessionSpool(ctx)

	dir := filepath.Join(c.opts.SpoolDir, "uploads")
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) == 0 {
		return
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		p := filepath.Join(dir, e.Name())
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		var task uploadTask
		if json.Unmarshal(data, &task) != nil || task.SessionUID == "" {
			_ = os.Remove(p)
			continue
		}
		if _, statErr := os.Stat(task.FilePath); os.IsNotExist(statErr) {
			_ = os.Remove(p)
			continue
		}
		if !c.uploadFileOnce(ctx, task) {
			return
		}
		_ = os.Remove(p)
		if !c.opts.KeepLocalRecords {
			_ = os.Remove(task.FilePath)
		}
	}
}

func (c *Client) uploadFileOnce(ctx context.Context, task uploadTask) bool {
	if err := c.ensureRegistered(ctx); err != nil {
		return false
	}
	f, err := os.Open(task.FilePath)
	if err != nil {
		return false
	}
	hasher := sha256.New()
	if _, err := io.Copy(hasher, f); err != nil {
		f.Close()
		return false
	}
	fileSHA := hex.EncodeToString(hasher.Sum(nil))
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		f.Close()
		return false
	}
	defer f.Close()

	endpoint := fmt.Sprintf("%s/api/v1/agent/sessions/%s/upload", c.opts.ServerURL, url.PathEscape(task.SessionUID))
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, endpoint, f)
	if err != nil {
		return false
	}
	req.Header.Set("Authorization", "Bearer "+c.getToken())
	req.Header.Set("X-Agent-ID", c.agentID)
	req.Header.Set("X-Content-SHA256", fileSHA)
	req.Header.Set("Content-Type", "application/gzip")

	res, err := c.httpClient.Do(req)
	if err != nil {
		return false
	}
	defer res.Body.Close()
	_, _ = io.Copy(io.Discard, res.Body)

	if res.StatusCode == http.StatusUnauthorized {
		c.clearToken()
		return false
	}
	if res.StatusCode == http.StatusNotFound {
		// 会话元数据可能尚在 sessionLoop 并发发送中，稍候由下轮重试或短延迟重试
		return false
	}
	return res.StatusCode >= 200 && res.StatusCode < 300
}

func (c *Client) countSpoolItems() int {
	total := 0
	for _, sub := range []string{"events", "sessions", "uploads"} {
		entries, err := os.ReadDir(filepath.Join(c.opts.SpoolDir, sub))
		if err == nil {
			total += len(entries)
		}
	}
	return total
}

// ==================== 公共 HTTP 与系统探测工具 ====================

func (c *Client) doJSON(ctx context.Context, method, path string, body any, out any, useEnroll bool) (int, error) {
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, err
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.opts.ServerURL+path, rdr)
	if err != nil {
		return 0, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if useEnroll {
		req.Header.Set("X-Enroll-Token", c.opts.EnrollToken)
	} else {
		req.Header.Set("Authorization", "Bearer "+c.getToken())
		req.Header.Set("X-Agent-ID", c.agentID)
	}

	res, err := c.httpClient.Do(req)
	if err != nil {
		return 0, err
	}
	defer res.Body.Close()

	respBytes, _ := io.ReadAll(io.LimitReader(res.Body, 4<<20))
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return res.StatusCode, fmt.Errorf("http %d: %s", res.StatusCode, strings.TrimSpace(string(respBytes)))
	}
	if out != nil && len(respBytes) > 0 {
		if err := json.Unmarshal(respBytes, out); err != nil {
			return res.StatusCode, err
		}
	}
	return res.StatusCode, nil
}

func resolveAgentID(override, hostname, spoolDir string) string {
	if s := strings.TrimSpace(override); s != "" {
		return s
	}
	idFile := filepath.Join(spoolDir, "agent_id")
	if data, err := os.ReadFile(idFile); err == nil {
		if s := strings.TrimSpace(string(data)); s != "" {
			return s
		}
	}
	// 优先基于 /etc/machine-id 派生稳定节点 ID，保证跨重启一致
	var id string
	if raw, err := os.ReadFile("/etc/machine-id"); err == nil {
		mid := strings.TrimSpace(string(raw))
		if len(mid) >= 12 {
			id = fmt.Sprintf("%s-%s", hostname, mid[:12])
		}
	}
	if id == "" {
		rnd, _ := store.RandomHex(6)
		id = fmt.Sprintf("%s-%s", hostname, rnd)
	}
	_ = os.WriteFile(idFile, []byte(id+"\n"), 0640)
	return id
}

func detectOutboundIP(serverURL string) string {
	if u, err := url.Parse(serverURL); err == nil && u.Host != "" {
		host := u.Host
		if !strings.Contains(host, ":") {
			if u.Scheme == "https" {
				host += ":443"
			} else {
				host += ":80"
			}
		}
		if conn, err := net.DialTimeout("udp", host, time.Second); err == nil {
			defer conn.Close()
			if addr, ok := conn.LocalAddr().(*net.UDPAddr); ok && addr.IP != nil {
				return addr.IP.String()
			}
		}
	}
	if ifaces, err := net.InterfaceAddrs(); err == nil {
		for _, a := range ifaces {
			if ipNet, ok := a.(*net.IPNet); ok && !ipNet.IP.IsLoopback() && ipNet.IP.To4() != nil {
				return ipNet.IP.String()
			}
		}
	}
	return "127.0.0.1"
}

func detectOSPrettyName() string {
	f, err := os.Open("/etc/os-release")
	if err == nil {
		defer f.Close()
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			line := sc.Text()
			if strings.HasPrefix(line, "PRETTY_NAME=") {
				return strings.Trim(strings.TrimPrefix(line, "PRETTY_NAME="), `"`)
			}
		}
	}
	if rel := detectKernelRelease(); rel != "" {
		return runtime.GOOS + " " + rel
	}
	return runtime.GOOS
}
