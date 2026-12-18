package tunnel

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"github.com/hashicorp/yamux"
)

// wsStreamConn 将 *websocket.Conn 适配为标准 io.ReadWriteCloser，供 yamux 多路复用使用
type wsStreamConn struct {
	ws      *websocket.Conn
	writeMu sync.Mutex
	readMu  sync.Mutex
	reader  io.Reader
}

func newWSStreamConn(ws *websocket.Conn) *wsStreamConn {
	return &wsStreamConn{ws: ws}
}

func (c *wsStreamConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	for {
		if c.reader == nil {
			_, r, err := c.ws.NextReader()
			if err != nil {
				return 0, err
			}
			c.reader = r
		}
		n, err := c.reader.Read(p)
		if errors.Is(err, io.EOF) {
			c.reader = nil
			if n > 0 {
				return n, nil
			}
			continue
		}
		return n, err
	}
}

func (c *wsStreamConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	_ = c.ws.SetWriteDeadline(time.Now().Add(30 * time.Second))
	if err := c.ws.WriteMessage(websocket.BinaryMessage, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *wsStreamConn) Close() error {
	return c.ws.Close()
}

type dialReq struct {
	Host string `json:"host"`
	Port int    `json:"port"`
}

type dialResp struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

func defaultYamuxConfig() *yamux.Config {
	cfg := yamux.DefaultConfig()
	cfg.EnableKeepAlive = true
	cfg.KeepAliveInterval = 20 * time.Second
	cfg.ConnectionWriteTimeout = 20 * time.Second
	cfg.LogOutput = io.Discard
	return cfg
}

// ==================== Server 侧反向隧道中枢 (Hub) ====================

type Hub struct {
	mu       sync.RWMutex
	sessions map[string]*yamux.Session
}

func NewHub() *Hub {
	return &Hub{
		sessions: make(map[string]*yamux.Session),
	}
}

// ServeAgentWS 在服务端接管 Agent 主动连入的 WebSocket 反向隧道，并阻塞直至断开
func (h *Hub) ServeAgentWS(agentID string, ws *websocket.Conn) {
	conn := newWSStreamConn(ws)
	sess, err := yamux.Client(conn, defaultYamuxConfig())
	if err != nil {
		_ = ws.Close()
		return
	}

	h.mu.Lock()
	if old, ok := h.sessions[agentID]; ok && old != nil {
		_ = old.Close()
	}
	h.sessions[agentID] = sess
	h.mu.Unlock()

	log.Printf("[TUNNEL] agent=%s reverse SSH tunnel connected", agentID)

	<-sess.CloseChan()

	h.mu.Lock()
	if cur, ok := h.sessions[agentID]; ok && cur == sess {
		delete(h.sessions, agentID)
	}
	h.mu.Unlock()
	_ = sess.Close()
	log.Printf("[TUNNEL] agent=%s reverse SSH tunnel disconnected", agentID)
}

func (h *Hub) IsOnline(agentID string) bool {
	if strings.TrimSpace(agentID) == "" {
		return false
	}
	h.mu.RLock()
	sess, ok := h.sessions[agentID]
	h.mu.RUnlock()
	return ok && sess != nil && !sess.IsClosed()
}

func (h *Hub) OnlineAgentIDs() []string {
	h.mu.RLock()
	defer h.mu.RUnlock()
	out := make([]string, 0, len(h.sessions))
	for id, sess := range h.sessions {
		if sess != nil && !sess.IsClosed() {
			out = append(out, id)
		}
	}
	return out
}

// Dial 通过指定 Agent 的反向隧道拨号到目标主机（如 Agent 本机 127.0.0.1:22 或同 VPC 内网地址）
func (h *Hub) Dial(ctx context.Context, agentID, targetHost string, targetPort int) (net.Conn, error) {
	h.mu.RLock()
	sess, ok := h.sessions[agentID]
	h.mu.RUnlock()
	if !ok || sess == nil || sess.IsClosed() {
		return nil, fmt.Errorf("agent %q 反向隧道未在线", agentID)
	}

	stream, err := sess.Open()
	if err != nil {
		return nil, fmt.Errorf("open tunnel stream to agent %s: %w", agentID, err)
	}

	if targetPort <= 0 || targetPort > 65535 {
		targetPort = 22
	}
	if strings.TrimSpace(targetHost) == "" {
		targetHost = "127.0.0.1"
	}

	// 应用上下文截止时间保护握手
	if dl, ok := ctx.Deadline(); ok {
		_ = stream.SetDeadline(dl)
	} else {
		_ = stream.SetDeadline(time.Now().Add(15 * time.Second))
	}

	reqLine, _ := json.Marshal(dialReq{Host: targetHost, Port: targetPort})
	reqLine = append(reqLine, '\n')
	if _, err := stream.Write(reqLine); err != nil {
		_ = stream.Close()
		return nil, fmt.Errorf("write tunnel dial req: %w", err)
	}

	br := bufio.NewReader(stream)
	respLine, err := br.ReadBytes('\n')
	if err != nil {
		_ = stream.Close()
		return nil, fmt.Errorf("read tunnel dial ack: %w", err)
	}
	var ack dialResp
	if err := json.Unmarshal(respLine, &ack); err != nil {
		_ = stream.Close()
		return nil, fmt.Errorf("invalid tunnel ack: %w", err)
	}
	if !ack.OK {
		_ = stream.Close()
		return nil, fmt.Errorf("agent 拨号目标 %s:%d 失败: %s", targetHost, targetPort, ack.Error)
	}

	// 清除握手截止时间，交由上层 SSH 协议接管
	_ = stream.SetDeadline(time.Time{})

	// 若 bufio 预读了多余字节，使用 bufferedConn 透传避免丢字节
	if br.Buffered() > 0 {
		return &bufferedNetConn{Conn: stream, br: br}, nil
	}
	return stream, nil
}

func (h *Hub) CloseAll() {
	h.mu.Lock()
	defer h.mu.Unlock()
	for id, sess := range h.sessions {
		if sess != nil {
			_ = sess.Close()
		}
		delete(h.sessions, id)
	}
}

type bufferedNetConn struct {
	net.Conn
	br *bufio.Reader
}

func (b *bufferedNetConn) Read(p []byte) (int, error) {
	return b.br.Read(p)
}

// ==================== Agent 侧出向反向隧道客户端 ====================

// RunAgentTunnel 建立并维持 Agent -> Server 的出向 WebSocket+yamux 隧道，接管服务端发起的 SSH 拨号流
func RunAgentTunnel(ctx context.Context, serverURL, agentID, agentToken string, tlsCfg *tls.Config) error {
	wsURL := strings.TrimRight(strings.TrimSpace(serverURL), "/")
	if strings.HasPrefix(wsURL, "https://") {
		wsURL = "wss://" + strings.TrimPrefix(wsURL, "https://")
	} else if strings.HasPrefix(wsURL, "http://") {
		wsURL = "ws://" + strings.TrimPrefix(wsURL, "http://")
	}
	wsURL += "/api/v1/agent/tunnel"

	dialer := websocket.Dialer{
		TLSClientConfig:  tlsCfg,
		HandshakeTimeout: 12 * time.Second,
	}
	hdr := http.Header{}
	hdr.Set("X-Agent-ID", agentID)
	hdr.Set("Authorization", "Bearer "+agentToken)

	ws, resp, err := dialer.DialContext(ctx, wsURL, hdr)
	if err != nil {
		if resp != nil {
			return fmt.Errorf("tunnel dial HTTP %d: %w", resp.StatusCode, err)
		}
		return err
	}
	defer ws.Close()

	conn := newWSStreamConn(ws)
	sess, err := yamux.Server(conn, defaultYamuxConfig())
	if err != nil {
		return fmt.Errorf("yamux server init: %w", err)
	}
	defer sess.Close()

	// 上下文取消时关闭隧道
	go func() {
		<-ctx.Done()
		_ = sess.Close()
		_ = ws.Close()
	}()

	log.Printf("[AGENT-TUNNEL] connected reverse SSH tunnel to %s", wsURL)

	for {
		stream, err := sess.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
		go handleAgentTunnelStream(ctx, stream)
	}
}

func handleAgentTunnelStream(ctx context.Context, stream net.Conn) {
	defer stream.Close()

	_ = stream.SetReadDeadline(time.Now().Add(10 * time.Second))
	br := bufio.NewReader(stream)
	line, err := br.ReadBytes('\n')
	if err != nil {
		return
	}
	_ = stream.SetReadDeadline(time.Time{})

	var req dialReq
	if err := json.Unmarshal(line, &req); err != nil {
		writeDialAck(stream, false, "invalid dial request")
		return
	}
	host := strings.TrimSpace(req.Host)
	if host == "" {
		host = "127.0.0.1"
	}
	port := req.Port
	if port <= 0 || port > 65535 {
		port = 22
	}

	primaryDialer := &net.Dialer{Timeout: 3 * time.Second}
	addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	target, err := primaryDialer.DialContext(ctx, "tcp", addr)
	if err != nil && host != "127.0.0.1" && host != "localhost" {
		// 若远端配置的是本机外网 IP 或 NAT 地址导致回环不通，自动快速回退拨号本机 127.0.0.1:<port>
		fallbackDialer := &net.Dialer{Timeout: 5 * time.Second}
		if localConn, lErr := fallbackDialer.DialContext(ctx, "tcp", net.JoinHostPort("127.0.0.1", fmt.Sprintf("%d", port))); lErr == nil {
			target = localConn
			err = nil
		}
	}
	if err != nil {
		writeDialAck(stream, false, err.Error())
		return
	}
	defer target.Close()

	writeDialAck(stream, true, "")

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(target, br)
		if tc, ok := target.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(stream, target)
	}()
	wg.Wait()
}

func writeDialAck(w io.Writer, ok bool, errMsg string) {
	b, _ := json.Marshal(dialResp{OK: ok, Error: errMsg})
	b = append(b, '\n')
	_, _ = w.Write(b)
}
