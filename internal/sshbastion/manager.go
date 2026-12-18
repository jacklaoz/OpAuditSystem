package sshbastion

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"op-audit/internal/notify"
	"op-audit/internal/rules"
	"op-audit/internal/storage"
	"op-audit/internal/store"
	"op-audit/internal/tunnel"

	"github.com/gorilla/websocket"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

const (
	ticketTTL       = 45 * time.Second
	maxRecentBuffer = 32 * 1024
	sshDialTimeout  = 12 * time.Second
)

// ConnectTicket 一次性短期 WebSocket 接入票据（避免将长效 JWT 或临时密码暴露在 URL 中）
type ConnectTicket struct {
	ID              string
	Mode            string // "ssh" | "watch"
	WebUserID       uint
	WebUsername     string
	WebUserRole     string
	ClientIP        string
	AssetID         *uint
	AssetName       string
	Host            string
	Port            int
	AgentID         string
	UseAgentTunnel  bool
	RemoteUser      string
	AuthType        string // password | private_key
	Secret          string // 仅驻留内存，消费即焚
	Passphrase      string
	BlockDangerous    bool
	AllowSFTPUpload   bool
	AllowSFTPDownload bool
	AllowSFTPDelete   bool
	Cols              int
	Rows              int
	WatchSessionUID string
	ExpiresAt       time.Time
}

// ActiveSessionInfo 供前端「在线会话监控」展示的活跃会话快照
type ActiveSessionInfo struct {
	SessionID      uint      `json:"session_id"`
	SessionUID     string    `json:"session_uid"`
	AssetID        *uint     `json:"asset_id"`
	AssetName      string    `json:"asset_name"`
	Host           string    `json:"host"`
	Port           int       `json:"port"`
	RemoteUser     string    `json:"remote_user"`
	WebUserID      uint      `json:"web_user_id"`
	WebUsername    string    `json:"web_username"`
	ClientIP       string    `json:"client_ip"`
	Cols           int       `json:"cols"`
	Rows           int       `json:"rows"`
	StartedAt      time.Time `json:"started_at"`
	DurationSec    float64   `json:"duration_sec"`
	CommandCount   int       `json:"command_count"`
	DangerCount    int       `json:"danger_count"`
	OutputBytes    int64     `json:"output_bytes"`
	WatcherCount   int       `json:"watcher_count"`
	BlockDangerous bool      `json:"block_dangerous"`
}

// TestResult SSH 连通性测试结果
type TestResult struct {
	OK          bool   `json:"ok"`
	LatencyMs   int64  `json:"latency_ms"`
	Fingerprint string `json:"fingerprint"`
	Error       string `json:"error,omitempty"`
}

type wsClientMsg struct {
	Type string `json:"type"`
	Data string `json:"data,omitempty"`
	Cols int    `json:"cols,omitempty"`
	Rows int    `json:"rows,omitempty"`
}

type wsServerMsg struct {
	Type           string `json:"type"`
	Data           string `json:"data,omitempty"`
	State          string `json:"state,omitempty"`
	Message        string `json:"message,omitempty"`
	SessionUID     string `json:"session_uid,omitempty"`
	SessionID      uint   `json:"session_id,omitempty"`
	AssetName      string `json:"asset_name,omitempty"`
	Host           string `json:"host,omitempty"`
	Port           int    `json:"port,omitempty"`
	RemoteUser     string `json:"remote_user,omitempty"`
	WebUsername    string `json:"web_username,omitempty"`
	ReadOnly       bool   `json:"readonly,omitempty"`
	Recording      bool   `json:"recording,omitempty"`
	BlockDangerous bool   `json:"block_dangerous,omitempty"`
	Command        string `json:"command,omitempty"`
	RiskLevel      string `json:"risk_level,omitempty"`
	Action         string `json:"action,omitempty"`
	RuleID         string `json:"rule_id,omitempty"`
	OutputBytes    int64  `json:"output_bytes,omitempty"`
	FileSize       int64  `json:"file_size,omitempty"`
	CommandCount   int    `json:"command_count,omitempty"`
	DangerCount    int    `json:"danger_count,omitempty"`
}

type liveSession struct {
	sessionID      uint
	sessionUID     string
	assetID        *uint
	assetName      string
	host           string
	port           int
	remoteUser     string
	webUserID      uint
	webUsername    string
	clientIP       string
	startedAt         time.Time
	blockDangerous    bool
	allowSFTPUpload   bool
	allowSFTPDownload bool
	allowSFTPDelete   bool

	recorder *CastRecorder
	parser   *LineAuditParser
	sshConn  *ssh.Client
	sshSess  *ssh.Session
	sshIn    io.WriteCloser

	sftpMu     sync.Mutex
	sftpClient *sftp.Client

	ws       *websocket.Conn
	rawOut   io.Writer // 非 WebSocket 客户端（如原生 :2222 SSH 网关）的直写通道
	rawClose func()    // 非 WebSocket 客户端的强制断开回调
	wsMu     sync.Mutex
	closeMu  sync.Mutex
	closed   bool

	metaMu       sync.RWMutex
	cols         int
	rows         int
	commandCount int
	dangerCount  int
	kickedBy     string
	kickReason   string

	watchMu   sync.Mutex
	recentBuf []byte
	watchers  map[chan string]struct{}
}

func (ls *liveSession) sendWS(msg wsServerMsg) error {
	ls.wsMu.Lock()
	defer ls.wsMu.Unlock()
	if ls.ws != nil {
		_ = ls.ws.SetWriteDeadline(time.Now().Add(10 * time.Second))
		return ls.ws.WriteJSON(msg)
	}
	if ls.rawOut != nil && msg.Type == "output" && msg.Data != "" {
		_, err := ls.rawOut.Write([]byte(msg.Data))
		return err
	}
	return nil
}

func (ls *liveSession) broadcastOutput(text string) {
	if text == "" {
		return
	}
	ls.watchMu.Lock()
	raw := []byte(text)
	ls.recentBuf = append(ls.recentBuf, raw...)
	if len(ls.recentBuf) > maxRecentBuffer {
		ls.recentBuf = ls.recentBuf[len(ls.recentBuf)-maxRecentBuffer:]
	}
	for ch := range ls.watchers {
		select {
		case ch <- text:
		default:
			// 慢速旁观者丢弃单帧，不阻塞真实 SSH 会话
		}
	}
	ls.watchMu.Unlock()
}

func (ls *liveSession) addWatcher() (snapshot string, ch chan string) {
	ch = make(chan string, 128)
	ls.watchMu.Lock()
	snapshot = string(ls.recentBuf)
	ls.watchers[ch] = struct{}{}
	ls.watchMu.Unlock()
	return snapshot, ch
}

func (ls *liveSession) removeWatcher(ch chan string) {
	ls.watchMu.Lock()
	if _, ok := ls.watchers[ch]; ok {
		delete(ls.watchers, ch)
		close(ch)
	}
	ls.watchMu.Unlock()
}

func (ls *liveSession) closeWatchers() {
	ls.watchMu.Lock()
	for ch := range ls.watchers {
		delete(ls.watchers, ch)
		close(ch)
	}
	ls.watchMu.Unlock()
}

func (ls *liveSession) forceClose(adminUser, reason string) {
	ls.metaMu.Lock()
	ls.kickedBy = adminUser
	ls.kickReason = reason
	ls.metaMu.Unlock()

	banner := fmt.Sprintf("\r\n\x1b[41;37m[BASTION TERMINATED] 会话已被管理员 %s 强制终止", adminUser)
	if strings.TrimSpace(reason) != "" {
		banner += fmt.Sprintf("（原因：%s）", strings.TrimSpace(reason))
	}
	banner += "\x1b[0m\r\n"

	if ls.recorder != nil {
		ls.recorder.WriteBanner(banner)
	}
	ls.broadcastOutput(banner)
	_ = ls.sendWS(wsServerMsg{Type: "output", Data: banner})
	_ = ls.sendWS(wsServerMsg{Type: "status", State: "kicked", Message: fmt.Sprintf("会话已被管理员 %s 强制终止", adminUser)})

	ls.closeMu.Lock()
	ls.sftpMu.Lock()
	if ls.sftpClient != nil {
		_ = ls.sftpClient.Close()
		ls.sftpClient = nil
	}
	ls.sftpMu.Unlock()
	if ls.sshSess != nil {
		_ = ls.sshSess.Close()
	}
	if ls.sshConn != nil {
		_ = ls.sshConn.Close()
	}
	if ls.ws != nil {
		_ = ls.ws.Close()
	}
	if ls.rawClose != nil {
		ls.rawClose()
	}
	ls.closeMu.Unlock()
}

// Manager 统一管理 WebSSH 一次性票据、活跃 SSH 代理会话、SFTP、反向隧道拨号、录像归档与实时旁观
type Manager struct {
	store      *store.Store
	recordsDir string
	vaultKey   []byte
	rulesPath  string
	tunnelHub  *tunnel.Hub
	notifier   *notify.Dispatcher
	storageMgr *storage.Manager

	upgrader websocket.Upgrader

	ticketMu sync.Mutex
	tickets  map[string]*ConnectTicket

	sessMu   sync.RWMutex
	sessions map[string]*liveSession

	stopCh chan struct{}
}

func NewManager(st *store.Store, recordsDir, rulesPath string, hub *tunnel.Hub, notifier *notify.Dispatcher, storageMgr *storage.Manager) (*Manager, error) {
	key, err := st.GetOrCreateSSHVaultKey()
	if err != nil {
		return nil, fmt.Errorf("init ssh vault key: %w", err)
	}
	m := &Manager{
		store:      st,
		recordsDir: recordsDir,
		vaultKey:   key,
		rulesPath:  rulesPath,
		tunnelHub:  hub,
		notifier:   notifier,
		storageMgr: storageMgr,
		upgrader: websocket.Upgrader{
			ReadBufferSize:  8192,
			WriteBufferSize: 8192,
			CheckOrigin: func(r *http.Request) bool {
				origin := strings.TrimSpace(r.Header.Get("Origin"))
				if origin == "" {
					return true
				}
				// 允许同源或常见反代场景，同时阻断明显不合法协议
				return strings.HasPrefix(origin, "http://") || strings.HasPrefix(origin, "https://")
			},
		},
		tickets:  make(map[string]*ConnectTicket),
		sessions: make(map[string]*liveSession),
		stopCh:   make(chan struct{}),
	}
	go m.ticketJanitor()
	return m, nil
}

func (m *Manager) VaultKey() []byte {
	return m.vaultKey
}

func (m *Manager) Encrypt(plain string) (string, error) {
	return EncryptSecret(m.vaultKey, plain)
}

func (m *Manager) Decrypt(enc string) (string, error) {
	return DecryptSecret(m.vaultKey, enc)
}

func (m *Manager) ticketJanitor() {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-m.stopCh:
			return
		case now := <-t.C:
			m.ticketMu.Lock()
			for id, tk := range m.tickets {
				if now.After(tk.ExpiresAt) {
					delete(m.tickets, id)
				}
			}
			m.ticketMu.Unlock()
		}
	}
}

// IssueTicket 签发 45 秒有效的一次性 WebSocket 票据
func (m *Manager) IssueTicket(tk *ConnectTicket) (string, error) {
	id, err := store.RandomHex(24)
	if err != nil {
		return "", err
	}
	tk.ID = id
	tk.ExpiresAt = time.Now().Add(ticketTTL)
	if tk.Cols <= 0 {
		tk.Cols = 120
	}
	if tk.Rows <= 0 {
		tk.Rows = 36
	}
	m.ticketMu.Lock()
	m.tickets[id] = tk
	m.ticketMu.Unlock()
	return id, nil
}

func (m *Manager) consumeTicket(id string) (*ConnectTicket, bool) {
	m.ticketMu.Lock()
	defer m.ticketMu.Unlock()
	tk, ok := m.tickets[id]
	if !ok {
		return nil, false
	}
	delete(m.tickets, id)
	if time.Now().After(tk.ExpiresAt) {
		return nil, false
	}
	return tk, true
}

func buildSSHClientConfig(username, authType, secret, passphrase string, fpOut *string) (*ssh.ClientConfig, error) {
	var authMethods []ssh.AuthMethod
	switch authType {
	case store.SSHAuthPrivateKey:
		if strings.TrimSpace(secret) == "" {
			return nil, errors.New("未提供 SSH 私钥")
		}
		var (
			signer ssh.Signer
			err    error
		)
		if passphrase != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase([]byte(secret), []byte(passphrase))
		} else {
			signer, err = ssh.ParsePrivateKey([]byte(secret))
		}
		if err != nil {
			return nil, fmt.Errorf("解析 SSH 私钥失败: %w", err)
		}
		authMethods = append(authMethods, ssh.PublicKeys(signer))
	default: // password
		if secret == "" {
			return nil, errors.New("未提供 SSH 登录密码")
		}
		authMethods = append(authMethods, ssh.Password(secret))
		authMethods = append(authMethods, ssh.KeyboardInteractive(
			func(user, instruction string, questions []string, echos []bool) ([]string, error) {
				ans := make([]string, len(questions))
				for i := range questions {
					ans[i] = secret
				}
				return ans, nil
			},
		))
	}

	return &ssh.ClientConfig{
		User: username,
		Auth: authMethods,
		HostKeyCallback: func(hostname string, remote net.Addr, key ssh.PublicKey) error {
			if fpOut != nil {
				*fpOut = ssh.FingerprintSHA256(key)
			}
			return nil
		},
		Timeout: sshDialTimeout,
	}, nil
}

// dialSSH 支持两种路径：直连 TCP 或通过指定 Agent 的出向反向隧道穿透 NAT/防火墙
func (m *Manager) dialSSH(ctx context.Context, host string, port int, agentID string, useAgentTunnel bool, cfg *ssh.ClientConfig) (*ssh.Client, string, error) {
	if port <= 0 || port > 65535 {
		port = 22
	}
	addr := net.JoinHostPort(strings.TrimSpace(host), fmt.Sprintf("%d", port))

	var (
		rawConn net.Conn
		err     error
		via     string
	)
	if useAgentTunnel && strings.TrimSpace(agentID) != "" && m.tunnelHub != nil {
		rawConn, err = m.tunnelHub.Dial(ctx, agentID, host, port)
		if err != nil {
			return nil, "", fmt.Errorf("Agent 反向隧道拨号失败: %w", err)
		}
		via = "agent-tunnel:" + agentID
	} else {
		dialer := &net.Dialer{Timeout: sshDialTimeout}
		rawConn, err = dialer.DialContext(ctx, "tcp", addr)
		if err != nil {
			return nil, "", fmt.Errorf("TCP 连接失败: %w", err)
		}
		via = "direct"
	}

	c, chans, reqs, err := ssh.NewClientConn(rawConn, addr, cfg)
	if err != nil {
		_ = rawConn.Close()
		return nil, via, fmt.Errorf("SSH 认证失败: %w", err)
	}
	return ssh.NewClient(c, chans, reqs), via, nil
}

// TestConnection 探测目标 SSH 主机连通性与认证有效性，并抓取主机公钥指纹（支持走 Agent 反向隧道）
func (m *Manager) TestConnection(ctx context.Context, host string, port int, agentID string, useAgentTunnel bool, username, authType, secret, passphrase string) TestResult {
	start := time.Now()
	if port <= 0 || port > 65535 {
		port = 22
	}
	var fp string
	cfg, err := buildSSHClientConfig(username, authType, secret, passphrase, &fp)
	if err != nil {
		return TestResult{OK: false, Error: err.Error()}
	}
	client, _, err := m.dialSSH(ctx, host, port, agentID, useAgentTunnel, cfg)
	if err != nil {
		return TestResult{OK: false, LatencyMs: time.Since(start).Milliseconds(), Fingerprint: fp, Error: err.Error()}
	}
	_ = client.Close()
	return TestResult{
		OK:          true,
		LatencyMs:   time.Since(start).Milliseconds(),
		Fingerprint: fp,
	}
}

// ListActiveSessions 返回当前所有活跃 WebSSH 会话状态
func (m *Manager) ListActiveSessions() []ActiveSessionInfo {
	m.sessMu.RLock()
	defer m.sessMu.RUnlock()

	items := make([]ActiveSessionInfo, 0, len(m.sessions))
	for _, ls := range m.sessions {
		ls.metaMu.RLock()
		cols, rows := ls.cols, ls.rows
		cmdCnt, dangerCnt := ls.commandCount, ls.dangerCount
		ls.metaMu.RUnlock()

		ls.watchMu.Lock()
		wCnt := len(ls.watchers)
		ls.watchMu.Unlock()

		var outBytes int64
		if ls.recorder != nil {
			outBytes = ls.recorder.OutputBytes()
		}
		items = append(items, ActiveSessionInfo{
			SessionID:      ls.sessionID,
			SessionUID:     ls.sessionUID,
			AssetID:        ls.assetID,
			AssetName:      ls.assetName,
			Host:           ls.host,
			Port:           ls.port,
			RemoteUser:     ls.remoteUser,
			WebUserID:      ls.webUserID,
			WebUsername:    ls.webUsername,
			ClientIP:       ls.clientIP,
			Cols:           cols,
			Rows:           rows,
			StartedAt:      ls.startedAt,
			DurationSec:    time.Since(ls.startedAt).Seconds(),
			CommandCount:   cmdCnt,
			DangerCount:    dangerCnt,
			OutputBytes:    outBytes,
			WatcherCount:   wCnt,
			BlockDangerous: ls.blockDangerous,
		})
	}
	return items
}

// KickSession 管理员强制断开指定活跃 WebSSH 会话
func (m *Manager) KickSession(sessionUID, adminUser, reason string) error {
	m.sessMu.RLock()
	ls, ok := m.sessions[sessionUID]
	m.sessMu.RUnlock()
	if !ok {
		return store.ErrNotFound
	}
	ls.forceClose(adminUser, reason)
	return nil
}

// FlushSessionByUID 强制将活跃会话录像缓冲区刷盘（便于即时预览）
func (m *Manager) FlushSessionByUID(sessionUID string) {
	m.sessMu.RLock()
	ls, ok := m.sessions[sessionUID]
	m.sessMu.RUnlock()
	if ok && ls.recorder != nil {
		ls.recorder.Flush()
	}
}

// CloseAll 优雅退出时关闭全部活跃 WebSSH 会话并完成录像归档
func (m *Manager) CloseAll() {
	select {
	case <-m.stopCh:
	default:
		close(m.stopCh)
	}
	m.sessMu.RLock()
	list := make([]*liveSession, 0, len(m.sessions))
	for _, ls := range m.sessions {
		list = append(list, ls)
	}
	m.sessMu.RUnlock()
	for _, ls := range list {
		ls.forceClose("system", "服务端关闭")
	}
}

// ServeWS 处理 WebSocket 升级并根据一次性票据分流至交互式 SSH 或只读旁观监控
func (m *Manager) ServeWS(w http.ResponseWriter, r *http.Request, ticketID string) {
	tk, ok := m.consumeTicket(strings.TrimSpace(ticketID))
	if !ok {
		http.Error(w, "invalid or expired ssh ticket", http.StatusUnauthorized)
		return
	}
	ws, err := m.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	if tk.Mode == "watch" {
		m.serveWatchSession(ws, tk)
		return
	}
	m.serveInteractiveSSH(ws, tk)
}

func (m *Manager) loadRuleConfig() *rules.RuleConfig {
	if strings.TrimSpace(m.rulesPath) == "" {
		return nil
	}
	cfg, err := rules.LoadConfig(m.rulesPath)
	if err != nil {
		return nil
	}
	return cfg
}

func (m *Manager) serveWatchSession(ws *websocket.Conn, tk *ConnectTicket) {
	defer ws.Close()
	var wsMu sync.Mutex
	writeJSON := func(msg wsServerMsg) error {
		wsMu.Lock()
		defer wsMu.Unlock()
		_ = ws.SetWriteDeadline(time.Now().Add(10 * time.Second))
		return ws.WriteJSON(msg)
	}

	m.sessMu.RLock()
	target, ok := m.sessions[tk.WatchSessionUID]
	m.sessMu.RUnlock()
	if !ok {
		_ = writeJSON(wsServerMsg{Type: "status", State: "closed", Message: "目标会话已结束或不存在"})
		return
	}

	_ = writeJSON(wsServerMsg{
		Type:        "meta",
		SessionUID:  target.sessionUID,
		SessionID:   target.sessionID,
		AssetName:   target.assetName,
		Host:        target.host,
		Port:        target.port,
		RemoteUser:  target.remoteUser,
		WebUsername: target.webUsername,
		ReadOnly:    true,
		Recording:   true,
	})
	_ = writeJSON(wsServerMsg{Type: "status", State: "connected", Message: "已接入只读实时旁观监控"})

	snap, ch := target.addWatcher()
	defer target.removeWatcher(ch)

	if snap != "" {
		_ = writeJSON(wsServerMsg{Type: "output", Data: snap})
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			_, raw, err := ws.ReadMessage()
			if err != nil {
				return
			}
			var cm wsClientMsg
			if json.Unmarshal(raw, &cm) == nil && cm.Type == "ping" {
				_ = writeJSON(wsServerMsg{Type: "pong"})
			}
			// 旁观模式忽略一切键盘输入，确保只读
		}
	}()

	for {
		select {
		case <-done:
			return
		case chunk, open := <-ch:
			if !open {
				_ = writeJSON(wsServerMsg{Type: "status", State: "closed", Message: "被监控会话已结束"})
				return
			}
			if err := writeJSON(wsServerMsg{Type: "output", Data: chunk}); err != nil {
				return
			}
		}
	}
}

func (m *Manager) serveInteractiveSSH(ws *websocket.Conn, tk *ConnectTicket) {
	defer ws.Close()

	now := time.Now()
	rnd, _ := store.RandomHex(5)
	sessionUID := fmt.Sprintf("webssh-%d-%s", now.Unix(), rnd)
	fileName := fmt.Sprintf("%s_%s_%s.cast.gz", sanitizeFilePart(tk.WebUsername), sanitizeFilePart(tk.Host), sessionUID)
	monthDir := now.Format("2006-01")
	finalPath := filepath.Join(m.recordsDir, "webssh", monthDir, fileName)

	ls := &liveSession{
		sessionUID:     sessionUID,
		assetID:        tk.AssetID,
		assetName:      tk.AssetName,
		host:           tk.Host,
		port:           tk.Port,
		remoteUser:     tk.RemoteUser,
		webUserID:      tk.WebUserID,
		webUsername:    tk.WebUsername,
		clientIP:       tk.ClientIP,
		startedAt:         now,
		blockDangerous:    tk.BlockDangerous,
		allowSFTPUpload:   tk.AllowSFTPUpload,
		allowSFTPDownload: tk.AllowSFTPDownload,
		allowSFTPDelete:   tk.AllowSFTPDelete,
		cols:              tk.Cols,
		rows:           tk.Rows,
		parser:         NewLineAuditParser(),
		ws:             ws,
		watchers:       make(map[chan string]struct{}),
	}

	_ = ls.sendWS(wsServerMsg{
		Type:    "status",
		State:   "connecting",
		Message: fmt.Sprintf("正在建立 SSH 连接 %s@%s:%d ...", tk.RemoteUser, tk.Host, tk.Port),
	})

	dbSess := &store.SSHSession{
		SessionUID:  sessionUID,
		AssetID:     tk.AssetID,
		AssetName:   tk.AssetName,
		Host:        tk.Host,
		Port:        tk.Port,
		RemoteUser:  tk.RemoteUser,
		WebUserID:   tk.WebUserID,
		WebUsername: tk.WebUsername,
		ClientIP:    tk.ClientIP,
		Cols:        tk.Cols,
		Rows:        tk.Rows,
		Status:      store.SSHSessionActive,
		FileName:    fileName,
		FilePath:    finalPath,
		StartedAt:   now,
	}
	if err := m.store.CreateSSHSession(dbSess); err != nil {
		_ = ls.sendWS(wsServerMsg{Type: "status", State: "error", Message: "创建审计会话记录失败: " + err.Error()})
		return
	}
	ls.sessionID = dbSess.ID

	failSession := func(errMsg string) {
		end := time.Now()
		_ = m.store.UpdateSSHSession(sessionUID, map[string]any{
			"status":       store.SSHSessionFailed,
			"error_msg":    errMsg,
			"ended_at":     &end,
			"duration_sec": end.Sub(now).Seconds(),
		})
		m.store.RecordOpLog(tk.WebUserID, tk.WebUsername, tk.WebUserRole, "SSH_LOGIN", fmt.Sprintf("%s@%s:%d", tk.RemoteUser, tk.Host, tk.Port), errMsg, tk.ClientIP, "failed")
		_ = ls.sendWS(wsServerMsg{Type: "status", State: "error", Message: errMsg})
	}

	var hostFP string
	sshCfg, err := buildSSHClientConfig(tk.RemoteUser, tk.AuthType, tk.Secret, tk.Passphrase, &hostFP)
	// 立即擦除票据中的明文凭证引用
	tk.Secret = ""
	tk.Passphrase = ""
	if err != nil {
		failSession(err.Error())
		return
	}

	dialCtx, dialCancel := context.WithTimeout(context.Background(), sshDialTimeout+5*time.Second)
	sshConn, via, err := m.dialSSH(dialCtx, tk.Host, tk.Port, tk.AgentID, tk.UseAgentTunnel, sshCfg)
	dialCancel()
	if err != nil {
		failSession(fmt.Sprintf("SSH 连接/认证失败: %v", err))
		return
	}
	ls.sshConn = sshConn
	_ = via

	sshSess, err := sshConn.NewSession()
	if err != nil {
		_ = sshConn.Close()
		failSession(fmt.Sprintf("创建 SSH 会话失败: %v", err))
		return
	}
	ls.sshSess = sshSess

	modes := ssh.TerminalModes{
		ssh.ECHO:          1,
		ssh.TTY_OP_ISPEED: 14400,
		ssh.TTY_OP_OSPEED: 14400,
	}
	if err := sshSess.RequestPty("xterm-256color", tk.Rows, tk.Cols, modes); err != nil {
		_ = sshSess.Close()
		_ = sshConn.Close()
		failSession(fmt.Sprintf("申请远端 PTY 失败: %v", err))
		return
	}

	stdinPipe, err := sshSess.StdinPipe()
	if err != nil {
		_ = sshSess.Close()
		_ = sshConn.Close()
		failSession(fmt.Sprintf("打开 SSH stdin 失败: %v", err))
		return
	}
	ls.sshIn = stdinPipe

	stdoutPipe, err := sshSess.StdoutPipe()
	if err != nil {
		_ = sshSess.Close()
		_ = sshConn.Close()
		failSession(fmt.Sprintf("打开 SSH stdout 失败: %v", err))
		return
	}
	stderrPipe, err := sshSess.StderrPipe()
	if err != nil {
		_ = sshSess.Close()
		_ = sshConn.Close()
		failSession(fmt.Sprintf("打开 SSH stderr 失败: %v", err))
		return
	}

	castTitle := fmt.Sprintf("WebSSH %s -> %s@%s:%d", tk.WebUsername, tk.RemoteUser, tk.Host, tk.Port)
	rec, err := NewCastRecorder(finalPath, tk.Cols, tk.Rows, castTitle, now)
	if err != nil {
		_ = sshSess.Close()
		_ = sshConn.Close()
		failSession(fmt.Sprintf("初始化录像文件失败: %v", err))
		return
	}
	ls.recorder = rec

	if err := sshSess.Shell(); err != nil {
		_, _, _, _, _ = rec.Close()
		_ = sshSess.Close()
		_ = sshConn.Close()
		failSession(fmt.Sprintf("启动远端 Shell 失败: %v", err))
		return
	}

	// 强制开启全程录像：会话建立瞬间写入审计抬头并立即刷盘
	startBanner := fmt.Sprintf(
		"\x1b[36m[WEBSSH AUDIT] 平台用户=%s | 目标=%s (%s@%s:%d) | 全程操作录像已开启\x1b[0m\r\n",
		tk.WebUsername, tk.AssetName, tk.RemoteUser, tk.Host, tk.Port,
	)
	rec.WriteBanner(startBanner)
	rec.Flush()

	if tk.AssetID != nil && *tk.AssetID > 0 {
		_ = m.store.TouchSSHAssetConnected(*tk.AssetID, hostFP, now)
	}
	m.store.RecordOpLog(
		tk.WebUserID, tk.WebUsername, tk.WebUserRole,
		"SSH_LOGIN", fmt.Sprintf("%s@%s:%d", tk.RemoteUser, tk.Host, tk.Port),
		fmt.Sprintf("WebSSH 登录成功 (asset=%s, session=%s, fp=%s)", tk.AssetName, sessionUID, hostFP),
		tk.ClientIP, "success",
	)

	m.sessMu.Lock()
	m.sessions[sessionUID] = ls
	m.sessMu.Unlock()

	// 退出清理与录像归档
	defer func() {
		m.sessMu.Lock()
		delete(m.sessions, sessionUID)
		m.sessMu.Unlock()

		ls.closeWatchers()
		ls.sftpMu.Lock()
		if ls.sftpClient != nil {
			_ = ls.sftpClient.Close()
			ls.sftpClient = nil
		}
		ls.sftpMu.Unlock()
		_ = sshSess.Close()
		_ = sshConn.Close()

		closedPath, fSize, durSec, outBytes, closeErr := rec.Close()
		if closeErr != nil {
			log.Printf("[WEBSSH REC ERR] session=%s err=%v", sessionUID, closeErr)
		}

		ls.metaMu.RLock()
		kickedBy := ls.kickedBy
		ls.metaMu.RUnlock()

		finalStatus := store.SSHSessionClosed
		if kickedBy != "" {
			finalStatus = store.SSHSessionKicked
		}
		end := time.Now()
		_ = m.store.UpdateSSHSession(sessionUID, map[string]any{
			"status":       finalStatus,
			"file_size":    fSize,
			"duration_sec": durSec,
			"output_bytes": outBytes,
			"kicked_by":    kickedBy,
			"ended_at":     &end,
		})
		m.enqueueRecordingArchive(sessionUID, now.Format("2006-01"), fileName, closedPath)
	}()

	_ = ls.sendWS(wsServerMsg{
		Type:           "meta",
		SessionUID:     sessionUID,
		SessionID:      ls.sessionID,
		AssetName:      tk.AssetName,
		Host:           tk.Host,
		Port:           tk.Port,
		RemoteUser:     tk.RemoteUser,
		WebUsername:    tk.WebUsername,
		ReadOnly:       false,
		Recording:      true,
		BlockDangerous: tk.BlockDangerous,
	})
	_ = ls.sendWS(wsServerMsg{
		Type:    "status",
		State:   "connected",
		Message: fmt.Sprintf("已连接到 %s@%s:%d（全程审计录像已开启）", tk.RemoteUser, tk.Host, tk.Port),
	})

	// 每 3 秒实时刷盘并向前端推送录像进度，确保在线会话录像随时可预览、异常中断不丢帧
	flushDone := make(chan struct{})
	defer close(flushDone)
	go func() {
		ticker := time.NewTicker(3 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-flushDone:
				return
			case <-ticker.C:
				rec.Flush()
				fSize := rec.CurrentFileSize()
				outBytes := rec.OutputBytes()
				ls.metaMu.RLock()
				cmdCnt, dangerCnt := ls.commandCount, ls.dangerCount
				ls.metaMu.RUnlock()
				_ = m.store.UpdateSSHSession(sessionUID, map[string]any{
					"file_size":    fSize,
					"duration_sec": time.Since(now).Seconds(),
					"output_bytes": outBytes,
				})
				_ = ls.sendWS(wsServerMsg{
					Type:         "rec_stats",
					Recording:    true,
					OutputBytes:  outBytes,
					FileSize:     fSize,
					CommandCount: cmdCnt,
					DangerCount:  dangerCnt,
				})
			}
		}
	}()

	// 并发转发 SSH stdout + stderr -> 录像 + WebSocket + 旁观者
	var outWG sync.WaitGroup
	pumpOut := func(r io.Reader) {
		defer outWG.Done()
		buf := make([]byte, 8192)
		for {
			n, rErr := r.Read(buf)
			if n > 0 {
				chunk := buf[:n]
				ls.parser.ObserveStdout(chunk)
				text := rec.WriteOutput(chunk)
				if text != "" {
					ls.broadcastOutput(text)
					if wErr := ls.sendWS(wsServerMsg{Type: "output", Data: text}); wErr != nil {
						return
					}
				}
			}
			if rErr != nil {
				return
			}
		}
	}
	outWG.Add(2)
	go pumpOut(stdoutPipe)
	go pumpOut(stderrPipe)

	// 监听远端会话结束
	sshDone := make(chan struct{})
	go func() {
		_ = sshSess.Wait()
		outWG.Wait()
		_ = ls.sendWS(wsServerMsg{Type: "status", State: "closed", Message: "远端 SSH 会话已关闭"})
		close(sshDone)
		_ = ws.Close()
	}()

	// 主循环：接收 WebSocket 输入 -> 命令审计与高危拦截 -> 写入 SSH stdin
	for {
		_, raw, err := ws.ReadMessage()
		if err != nil {
			break
		}
		var cm wsClientMsg
		if err := json.Unmarshal(raw, &cm); err != nil {
			continue
		}
		switch cm.Type {
		case "ping":
			_ = ls.sendWS(wsServerMsg{Type: "pong"})
		case "resize":
			if cm.Cols > 0 && cm.Rows > 0 && cm.Cols <= 500 && cm.Rows <= 200 {
				ls.metaMu.Lock()
				ls.cols = cm.Cols
				ls.rows = cm.Rows
				ls.metaMu.Unlock()
				_ = sshSess.WindowChange(cm.Rows, cm.Cols)
				rec.WriteResize(cm.Cols, cm.Rows)
			}
		case "input":
			if cm.Data == "" {
				continue
			}
			if !m.handleClientInput(ls, stdinPipe, cm.Data) {
				break
			}
		}
	}

	_ = stdinPipe.Close()
	_ = sshSess.Close()
	select {
	case <-sshDone:
	case <-time.After(2 * time.Second):
	}
}

// handleClientInput 处理前端按键/粘贴输入，实现命令审计、输入录像与高危命令前置阻断
func (m *Manager) handleClientInput(ls *liveSession, stdinPipe io.WriteCloser, data string) bool {
	// 不含回车/换行时直接喂给解析器并转发到远端（非密码输入同步写入录像 "i" 帧）
	if !strings.ContainsAny(data, "\r\n") {
		_, isSecret, _ := ls.parser.PeekPendingCommand()
		_ = ls.parser.FeedInput(data)
		if !isSecret && ls.recorder != nil {
			ls.recorder.WriteInput(data)
		}
		if _, err := stdinPipe.Write([]byte(data)); err != nil {
			return false
		}
		return true
	}

	// 包含回车/换行时按行分段处理，以便在回车提交前准确拦截单行输入或粘贴的高危命令
	rem := data
	for len(rem) > 0 {
		idx := strings.IndexAny(rem, "\r\n")
		if idx < 0 {
			_ = ls.parser.FeedInput(rem)
			if _, err := stdinPipe.Write([]byte(rem)); err != nil {
				return false
			}
			break
		}

		prefix := rem[:idx]
		nl := rem[idx : idx+1]
		rem = rem[idx+1:]
		// 合并 \r\n 为一次回车提交
		if nl == "\r" && strings.HasPrefix(rem, "\n") {
			rem = rem[1:]
		}

		// 若 prefix 本身（例如粘贴整行命令）尚未发给远端，先预览即将提交的完整命令
		pendingBefore, isSecret, inAlt := ls.parser.PeekPendingCommand()
		if inAlt {
			if _, err := stdinPipe.Write([]byte(prefix + nl)); err != nil {
				return false
			}
			continue
		}

		submitted := ls.parser.FeedInput(prefix + nl)
		if len(submitted) == 0 || isSecret {
			// 密码输入或空行：完整透传，若为密码则记录脱敏条目
			if len(submitted) > 0 && submitted[0].Redacted {
				m.recordAuditedCommand(ls, submitted[0].Command, CommandVerdict{
					RiskLevel: store.SSHRiskNormal,
					Action:    store.SSHCmdActionAllow,
				})
			}
			if _, err := stdinPipe.Write([]byte(prefix + nl)); err != nil {
				return false
			}
			continue
		}

		cmdText := submitted[0].Command
		verdict := EvaluateCommand(cmdText, ls.blockDangerous, m.loadRuleConfig())
		m.recordAuditedCommand(ls, cmdText, verdict)

		if verdict.Action == store.SSHCmdActionBlock {
			// 阻止该命令执行：若先前已有字符在远端输入行，发送 Ctrl+C 取消输入行，不转发回车
			if pendingBefore != "" {
				_, _ = stdinPipe.Write([]byte{0x03})
			}
			banner := fmt.Sprintf(
				"\r\n\x1b[41;37m[WEBSSH BASTION BLOCKED] [%s/%s] %s\x1b[0m\r\n",
				verdict.MatchedRule, verdict.RiskLevel, verdict.Reason,
			)
			ls.recorder.WriteBanner(banner)
			ls.broadcastOutput(banner)
			_ = ls.sendWS(wsServerMsg{Type: "output", Data: banner})
			_ = ls.sendWS(wsServerMsg{
				Type:      "audit",
				Command:   cmdText,
				RiskLevel: verdict.RiskLevel,
				Action:    verdict.Action,
				RuleID:    verdict.MatchedRule,
				Message:   verdict.Reason,
			})
			// 粘贴多行命令中一旦命中高危拦截，终止后续行继续下发
			return true
		}

		if verdict.Action == store.SSHCmdActionAlert {
			_ = ls.sendWS(wsServerMsg{
				Type:      "audit",
				Command:   cmdText,
				RiskLevel: verdict.RiskLevel,
				Action:    verdict.Action,
				RuleID:    verdict.MatchedRule,
				Message:   verdict.Reason,
			})
		}

		if !isSecret && ls.recorder != nil {
			ls.recorder.WriteInput(prefix + nl)
		}
		if _, err := stdinPipe.Write([]byte(prefix + nl)); err != nil {
			return false
		}
	}
	return true
}

func (m *Manager) recordAuditedCommand(ls *liveSession, cmdText string, verdict CommandVerdict) {
	relSec := 0.0
	if ls.recorder != nil {
		relSec = ls.recorder.RelSec()
	}
	now := time.Now()
	rec := &store.SSHCommandLog{
		SessionID:   ls.sessionID,
		SessionUID:  ls.sessionUID,
		AssetName:   ls.assetName,
		Host:        ls.host,
		RemoteUser:  ls.remoteUser,
		WebUsername: ls.webUsername,
		Command:     cmdText,
		RiskLevel:   verdict.RiskLevel,
		MatchedRule: verdict.MatchedRule,
		Action:      verdict.Action,
		RelSec:      relSec,
		ExecutedAt:  now,
	}
	_ = m.store.CreateSSHCommandLog(rec)

	ls.metaMu.Lock()
	ls.commandCount++
	if verdict.RiskLevel != store.SSHRiskNormal {
		ls.dangerCount++
	}
	cmdCnt, dangerCnt := ls.commandCount, ls.dangerCount
	ls.metaMu.Unlock()

	// 每条命令落库后立即刷盘录像，保证实时回放零延迟
	if ls.recorder != nil {
		ls.recorder.Flush()
		_ = ls.sendWS(wsServerMsg{
			Type:         "rec_stats",
			Recording:    true,
			OutputBytes:  ls.recorder.OutputBytes(),
			FileSize:     ls.recorder.CurrentFileSize(),
			CommandCount: cmdCnt,
			DangerCount:  dangerCnt,
		})
	}

	// 高危阻断或告警同时联动写入平台总审计事件表（AuditEvent），实现态势大屏与审计中心统一呈现
	if verdict.Action == store.SSHCmdActionBlock || verdict.Action == store.SSHCmdActionAlert {
		rnd, _ := store.RandomHex(5)
		evType := "ALERT"
		src := "webssh:bastion(ALERT)"
		act := "ALERT"
		if verdict.Action == store.SSHCmdActionBlock {
			evType = "BLOCKED"
			src = "webssh:bastion(BLOCK)"
			act = "KILL"
		}
		toks := splitShellTokens(cmdText)
		binName := "shell"
		if len(toks) > 0 {
			binName = filepath.Base(toks[0])
		}
		targetPreview := cmdText
		if len(targetPreview) > 240 {
			targetPreview = targetPreview[:240]
		}
		ev := &store.AuditEvent{
			EventUID:   fmt.Sprintf("webssh-%d-%s", now.UnixNano(), rnd),
			AgentID:    "webssh-bastion",
			Hostname:   ls.assetName,
			HostIP:     ls.host,
			EventType:  evType,
			Source:     src,
			RuleID:     verdict.MatchedRule,
			Severity:   verdict.RiskLevel,
			Action:     act,
			Username:   fmt.Sprintf("%s->%s", ls.webUsername, ls.remoteUser),
			TTYName:    "webssh",
			Binary:     binName,
			Target:     targetPreview,
			SessionKey: ls.sessionUID,
			SessionUID: ls.sessionUID,
			RelSec:     relSec,
			Status:     store.EventStatusOpen,
			OccurredAt: now,
		}
		_ = m.store.CreateAuditEvent(ev)
		if m.notifier != nil {
			m.notifier.DispatchAuditEvent(ev)
		}
	}
}

// DialAssetSSH 复用堡垒机 AES-256-GCM 凭证解密与 Agent 反向隧道拨号能力（供批量运维与自动改密轮换使用）
func (m *Manager) DialAssetSSH(ctx context.Context, asset *store.SSHAsset) (*ssh.Client, string, error) {
	if asset == nil {
		return nil, "", errors.New("ssh asset is nil")
	}
	if asset.AuthType == store.SSHAuthManual || asset.EncryptedSecret == "" {
		return nil, "", fmt.Errorf("资产 %s 未配置托管密码/私钥，无法后台自动连接", asset.Name)
	}
	secret, err := m.Decrypt(asset.EncryptedSecret)
	if err != nil {
		return nil, "", fmt.Errorf("解密资产凭证失败: %w", err)
	}
	var passphrase string
	if asset.EncryptedPassphrase != "" {
		passphrase, _ = m.Decrypt(asset.EncryptedPassphrase)
	}
	var fp string
	cfg, err := buildSSHClientConfig(asset.Username, asset.AuthType, secret, passphrase, &fp)
	secret, passphrase = "", ""
	if err != nil {
		return nil, "", err
	}
	return m.dialSSH(ctx, asset.Host, asset.Port, asset.AgentID, asset.UseAgentTunnel, cfg)
}

// DialWithCustomCredentials 使用指定的新密码/私钥直接验证资产连通性（用于改密轮换的原子校验）
func (m *Manager) DialWithCustomCredentials(ctx context.Context, asset *store.SSHAsset, authType, secret, passphrase string) (*ssh.Client, error) {
	var fp string
	cfg, err := buildSSHClientConfig(asset.Username, authType, secret, passphrase, &fp)
	if err != nil {
		return nil, err
	}
	cli, _, err := m.dialSSH(ctx, asset.Host, asset.Port, asset.AgentID, asset.UseAgentTunnel, cfg)
	return cli, err
}

func (m *Manager) enqueueRecordingArchive(sessionUID, monthDir, fileName, localPath string) {
	if strings.TrimSpace(localPath) == "" {
		return
	}
	// 先异步完成 .cast.gz 全文倒排索引，再执行 S3/MinIO 归档（防止 DeleteLocalAfterArchive 与索引读取竞态）
	go func() {
		if m.store != nil && strings.TrimSpace(sessionUID) != "" {
			if sess, err := m.store.GetSSHSessionByUID(sessionUID); err == nil && sess != nil {
				_, _ = m.store.IndexRecordingFile(store.RecordingTypeSSH, sess.ID, localPath)
			}
		}
		if m.storageMgr == nil || !m.storageMgr.IsS3Enabled() {
			return
		}
		if monthDir == "" {
			monthDir = time.Now().Format("2006-01")
		}
		relKey := fmt.Sprintf("webssh/%s/%s", monthDir, filepath.Base(fileName))
		m.storageMgr.EnqueueArchive(storage.ArchiveJob{
			ObjectKey: relKey,
			LocalPath: localPath,
			OnArchived: func(fullKey string, size int64, _ string) {
				_ = m.store.UpdateSSHSessionStorageByUID(sessionUID, store.StorageBackendS3, fullKey, size)
			},
		})
	}()
}

func sanitizeFilePart(s string) string {
	s = strings.TrimSpace(s)
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	res := strings.Trim(b.String(), "._")
	if res == "" {
		return "host"
	}
	if len(res) > 40 {
		return res[:40]
	}
	return res
}
