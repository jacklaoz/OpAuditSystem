package sensor

import (
	"bufio"
	"context"
	"encoding/json"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const maxBridgeLineBytes = 256 * 1024

// PTYBridgeServer 运行在 Agent 守护进程内，监听本地 Unix Domain Socket，接收 sshd ForceCommand (pty-wrapper)
// 回传的实时终端输出帧与命令阻断/告警事件，并强制使用内核验证的对端 UID (SO_PEERCRED / LOCAL_PEERCRED) 防本地提权伪造。
type PTYBridgeServer struct {
	socketPath string
	ln         net.Listener
	onEvent    func(*Event)
	wg         sync.WaitGroup
	closeOnce  sync.Once
}

func StartPTYBridgeServer(ctx context.Context, socketPath string, onEvent func(*Event)) (*PTYBridgeServer, error) {
	socketPath = strings.TrimSpace(socketPath)
	if socketPath == "" {
		return nil, nil
	}
	if dir := filepath.Dir(socketPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return nil, err
		}
	}
	_ = os.Remove(socketPath)
	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		return nil, err
	}
	// 允许 sshd ForceCommand 以普通登录用户身份向本地 root Agent 提交审计事件（服务端会校验内核 PeerUID）
	_ = os.Chmod(socketPath, 0622)

	srv := &PTYBridgeServer{
		socketPath: socketPath,
		ln:         ln,
		onEvent:    onEvent,
	}
	srv.wg.Add(1)
	go srv.acceptLoop(ctx)
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()
	return srv, nil
}

func (s *PTYBridgeServer) SocketPath() string {
	if s == nil {
		return ""
	}
	return s.socketPath
}

func (s *PTYBridgeServer) acceptLoop(ctx context.Context) {
	defer s.wg.Done()
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				return
			default:
				if strings.Contains(err.Error(), "use of closed network connection") {
					return
				}
				time.Sleep(100 * time.Millisecond)
				continue
			}
		}
		s.wg.Add(1)
		go s.handleConn(ctx, conn)
	}
}

func (s *PTYBridgeServer) handleConn(ctx context.Context, conn net.Conn) {
	defer s.wg.Done()
	defer conn.Close()

	peerUID, peerPID, hasCred := peerCredFromConn(conn)

	sc := bufio.NewScanner(conn)
	sc.Buffer(make([]byte, 0, 16*1024), maxBridgeLineBytes)
	for sc.Scan() {
		select {
		case <-ctx.Done():
			return
		default:
		}
		var ev Event
		if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
			continue
		}
		// 安全加固：对非 root 对端强制使用内核验证的真实 UID，防止普通用户伪造其他用户的审计身份
		if hasCred && peerUID != 0 {
			ev.LoginUID = peerUID
			if peerPID > 0 {
				ev.Pid = peerPID
			}
		}
		if ev.TsNs == 0 {
			ev.TsNs = uint64(time.Now().UnixNano())
		}
		if ev.TTYName == "" {
			ev.TTYName = "pty-ssh"
		}
		if s.onEvent != nil {
			s.onEvent(&ev)
		}
	}
}

func (s *PTYBridgeServer) Close() error {
	if s == nil {
		return nil
	}
	var err error
	s.closeOnce.Do(func() {
		if s.ln != nil {
			err = s.ln.Close()
		}
		if s.socketPath != "" {
			_ = os.Remove(s.socketPath)
		}
		s.wg.Wait()
	})
	return err
}

// PTYBridgeClient 供 -mode=pty-wrapper 向本机 Agent 守护进程推送审计事件
type PTYBridgeClient struct {
	mu   sync.Mutex
	conn net.Conn
	enc  *json.Encoder
}

func DialPTYBridge(socketPath string) *PTYBridgeClient {
	socketPath = strings.TrimSpace(socketPath)
	if socketPath == "" {
		return nil
	}
	conn, err := net.DialTimeout("unix", socketPath, 600*time.Millisecond)
	if err != nil {
		log.Printf("[PTY-WRAPPER WARN] agent bridge %s unavailable (%v); using local recording fallback", socketPath, err)
		return nil
	}
	return &PTYBridgeClient{
		conn: conn,
		enc:  json.NewEncoder(conn),
	}
}

func (c *PTYBridgeClient) Send(ev *Event) bool {
	if c == nil || ev == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn == nil {
		return false
	}
	_ = c.conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	if err := c.enc.Encode(ev); err != nil {
		_ = c.conn.Close()
		c.conn = nil
		return false
	}
	return true
}

func (c *PTYBridgeClient) Close() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn != nil {
		_ = c.conn.Close()
		c.conn = nil
	}
}
