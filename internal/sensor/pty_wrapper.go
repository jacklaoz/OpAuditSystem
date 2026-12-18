package sensor

import (
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"op-audit/internal/rules"

	"golang.org/x/sys/unix"
)

// PTYWrapperOptions 配置 sshd ForceCommand L1 透明包装模式（兼容 FreeBSD / OpenBSD / NetBSD / Linux）
type PTYWrapperOptions struct {
	RulesPath   string
	RecordsDir  string
	SpoolDir    string
	SocketPath  string
	OrigCommand string // 留空则读取 os.Getenv("SSH_ORIGINAL_COMMAND")
	Shell       string // 留空则读取 os.Getenv("SHELL") 或 /bin/sh
}

// localCastFallback 当本机 Agent 守护进程未运行时，将录像安全落盘至 recordsDir 防止审计丢失
type localCastFallback struct {
	mu       sync.Mutex
	started  time.Time
	filePath string
	file     *os.File
	gz       *gzip.Writer
}

func newLocalCastFallback(recordsDir, ttyName string, uid uint32, cols, rows int) *localCastFallback {
	if strings.TrimSpace(recordsDir) == "" {
		return nil
	}
	if err := os.MkdirAll(recordsDir, 0750); err != nil {
		return nil
	}
	if cols <= 0 {
		cols = 120
	}
	if rows <= 0 {
		rows = 36
	}
	now := time.Now()
	safeTTY := strings.NewReplacer("/", "_", " ", "_").Replace(ttyName)
	name := fmt.Sprintf("bsd_%d_%s_%d.cast.gz", uid, safeTTY, now.Unix())
	fullPath := filepath.Join(recordsDir, name)
	f, err := os.OpenFile(fullPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0640)
	if err != nil {
		return nil
	}
	gz := gzip.NewWriter(f)
	hdr, _ := json.Marshal(map[string]any{
		"version":   2,
		"width":     cols,
		"height":    rows,
		"timestamp": now.Unix(),
		"title":     fmt.Sprintf("bsd-pty %s uid=%d", ttyName, uid),
	})
	_, _ = gz.Write(append(hdr, '\n'))
	return &localCastFallback{
		started:  now,
		filePath: fullPath,
		file:     f,
		gz:       gz,
	}
}

func (l *localCastFallback) Write(evType, payload string) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.gz == nil {
		return
	}
	rel := time.Since(l.started).Seconds()
	if rel < 0 {
		rel = 0
	}
	row, _ := json.Marshal([]any{rel, evType, payload})
	_, _ = l.gz.Write(append(row, '\n'))
}

func (l *localCastFallback) Close() {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.gz != nil {
		_ = l.gz.Close()
		l.gz = nil
	}
	if l.file != nil {
		_ = l.file.Close()
		l.file = nil
	}
}

func loadBestRulesForWrapper(rulesPath, spoolDir string) *rules.RuleConfig {
	// 优先加载 Agent 从中心同步下来的最新策略文件
	if strings.TrimSpace(spoolDir) != "" {
		synced := filepath.Join(spoolDir, "rules_synced.yaml")
		if cfg, err := rules.LoadConfig(synced); err == nil {
			return cfg
		}
	}
	if strings.TrimSpace(rulesPath) != "" {
		if cfg, err := rules.LoadConfig(rulesPath); err == nil {
			return cfg
		}
	}
	return &rules.RuleConfig{}
}

// RunPTYWrapper 执行 L1 ForceCommand 同步命令拦截与终端录像（返回子进程退出码；命中高危阻断返回 126）
func RunPTYWrapper(opts PTYWrapperOptions) int {
	cfg := loadBestRulesForWrapper(opts.RulesPath, opts.SpoolDir)
	matcher := NewRuleMatcher(cfg)
	recEnabled := matcher.RecordingEnabled()

	uid := uint32(os.Getuid())
	pid := uint32(os.Getpid())
	cwd, _ := os.Getwd()
	shell := strings.TrimSpace(opts.Shell)
	if shell == "" {
		shell = strings.TrimSpace(os.Getenv("SHELL"))
	}
	if shell == "" {
		shell = "/bin/sh"
	}

	origCmd := opts.OrigCommand
	if origCmd == "" {
		origCmd = os.Getenv("SSH_ORIGINAL_COMMAND")
	}

	bridge := DialPTYBridge(opts.SocketPath)
	defer bridge.Close()

	// ==================== 1. 非交互式 SSH 命令执行 (ssh host "cmd") ====================
	if strings.TrimSpace(origCmd) != "" {
		ttyTag := fmt.Sprintf("ssh-exec-%d", pid)
		var fallback *localCastFallback
		if bridge == nil && recEnabled {
			fallback = newLocalCastFallback(opts.RecordsDir, ttyTag, uid, 120, 36)
			defer fallback.Close()
		}

		emit := func(ev *Event) {
			if bridge != nil && bridge.Send(ev) {
				return
			}
			if fallback != nil && ev.Type == EventOutput {
				fallback.Write("o", string(ev.Data))
			}
		}

		if hit, matched := matcher.EvaluateCommandLine(origCmd, cwd, SourceBSDPTYWrapper); matched {
			evType := EventCmdAlert
			if hit.Action == rules.ActionKill {
				evType = EventCmdBlock
			}
			emit(&Event{
				TsNs:     uint64(time.Now().UnixNano()),
				Type:     evType,
				Pid:      pid,
				LoginUID: uid,
				TTYName:  ttyTag,
				Cmd:      &hit,
			})
			if hit.Action == rules.ActionKill {
				banner := fmt.Sprintf("\r\n\x1b[1;31m[BSD-AUDIT BLOCKED] rule=%s binary=%s target=%s (blocked before execution)\x1b[0m\r\n",
					hit.RuleID, hit.Binary, hit.Target)
				_, _ = io.WriteString(os.Stderr, banner)
				emit(&Event{
					TsNs:     uint64(time.Now().UnixNano()),
					Type:     EventOutput,
					Pid:      pid,
					LoginUID: uid,
					TTYName:  ttyTag,
					Data:     []byte(fmt.Sprintf("$ %s\r\n%s", origCmd, banner)),
				})
				return 126
			}
		}

		emit(&Event{
			TsNs:     uint64(time.Now().UnixNano()),
			Type:     EventOutput,
			Pid:      pid,
			LoginUID: uid,
			TTYName:  ttyTag,
			Data:     []byte("$ " + origCmd + "\r\n"),
		})

		cmd := exec.Command(shell, "-c", origCmd)
		cmd.Stdin = os.Stdin
		var outMu sync.Mutex
		teeOut := &eventTeeWriter{
			dst: os.Stdout,
			onWrite: func(p []byte) {
				outMu.Lock()
				defer outMu.Unlock()
				cp := append([]byte(nil), p...)
				emit(&Event{
					TsNs:     uint64(time.Now().UnixNano()),
					Type:     EventOutput,
					Pid:      pid,
					LoginUID: uid,
					TTYName:  ttyTag,
					Data:     cp,
				})
			},
		}
		teeErr := &eventTeeWriter{
			dst: os.Stderr,
			onWrite: func(p []byte) {
				outMu.Lock()
				defer outMu.Unlock()
				cp := append([]byte(nil), p...)
				emit(&Event{
					TsNs:     uint64(time.Now().UnixNano()),
					Type:     EventOutput,
					Pid:      pid,
					LoginUID: uid,
					TTYName:  ttyTag,
					Data:     cp,
				})
			},
		}
		cmd.Stdout = teeOut
		cmd.Stderr = teeErr

		if err := cmd.Run(); err != nil {
			var exitErr *exec.ExitError
			if errors.As(err, &exitErr) {
				return exitErr.ExitCode()
			}
			return 1
		}
		return 0
	}

	// ==================== 2. 交互式 SSH 登录：分配 PTY + 同步命令拦截 + 全屏录像 ====================
	master, slave, ttyName, err := openPTY()
	if err != nil {
		// 极端无 PTY 环境降级直接启动交互 shell，避免锁死管理员登录
		cmd := exec.Command(shell)
		cmd.Stdin = os.Stdin
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		if runErr := cmd.Run(); runErr != nil {
			var exitErr *exec.ExitError
			if errors.As(runErr, &exitErr) {
				return exitErr.ExitCode()
			}
			return 1
		}
		return 0
	}
	defer master.Close()

	// 同步初始终端窗口大小
	cols, rows := 120, 36
	if ws, err := unix.IoctlGetWinsize(int(os.Stdin.Fd()), unix.TIOCGWINSZ); err == nil && ws != nil {
		if ws.Col > 0 {
			cols = int(ws.Col)
		}
		if ws.Row > 0 {
			rows = int(ws.Row)
		}
		_ = unix.IoctlSetWinsize(int(master.Fd()), unix.TIOCSWINSZ, ws)
	}

	var fallback *localCastFallback
	if bridge == nil && recEnabled {
		fallback = newLocalCastFallback(opts.RecordsDir, ttyName, uid, cols, rows)
		defer fallback.Close()
	}

	emit := func(ev *Event) {
		if bridge != nil && bridge.Send(ev) {
			return
		}
		if fallback != nil {
			switch ev.Type {
			case EventOutput:
				fallback.Write("o", string(ev.Data))
			case EventResize:
				fallback.Write("r", fmt.Sprintf("%dx%d", ev.Cols, ev.Rows))
			}
		}
	}

	// 将 stdin 设为 raw 模式并确保退出时恢复
	origTermios, termErr := makeStdinRaw(int(os.Stdin.Fd()))
	if termErr == nil && origTermios != nil {
		defer func() {
			_ = setTermios(int(os.Stdin.Fd()), origTermios)
		}()
	}

	cmd := exec.Command(shell, "-l")
	cmd.Stdin = slave
	cmd.Stdout = slave
	cmd.Stderr = slave
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setsid:  true,
		Setctty: true,
		Ctty:    0,
	}
	if err := cmd.Start(); err != nil {
		_ = slave.Close()
		_, _ = fmt.Fprintf(os.Stderr, "[BSD-AUDIT ERR] start shell %s failed: %v\r\n", shell, err)
		return 1
	}
	_ = slave.Close()

	// 监听 SIGWINCH 同步终端缩放并记录 resize 帧
	winchCh := make(chan os.Signal, 2)
	signal.Notify(winchCh, syscall.SIGWINCH)
	stopWinch := make(chan struct{})
	go func() {
		for {
			select {
			case <-stopWinch:
				return
			case <-winchCh:
				if ws, err := unix.IoctlGetWinsize(int(os.Stdin.Fd()), unix.TIOCGWINSZ); err == nil && ws != nil {
					_ = unix.IoctlSetWinsize(int(master.Fd()), unix.TIOCSWINSZ, ws)
					emit(&Event{
						TsNs:     uint64(time.Now().UnixNano()),
						Type:     EventResize,
						Pid:      uint32(cmd.Process.Pid),
						LoginUID: uid,
						TTYName:  ttyName,
						Cols:     ws.Col,
						Rows:     ws.Row,
					})
				}
			}
		}
	}()
	defer func() {
		signal.Stop(winchCh)
		close(stopWinch)
	}()

	// PTY master -> 用户屏幕 + 录像输出流
	outDone := make(chan struct{})
	go func() {
		defer close(outDone)
		buf := make([]byte, 8192)
		for {
			n, rErr := master.Read(buf)
			if n > 0 {
				chunk := append([]byte(nil), buf[:n]...)
				_, _ = os.Stdout.Write(chunk)
				if recEnabled {
					emit(&Event{
						TsNs:     uint64(time.Now().UnixNano()),
						Type:     EventOutput,
						Pid:      uint32(cmd.Process.Pid),
						LoginUID: uid,
						TTYName:  ttyName,
						Data:     chunk,
					})
				}
			}
			if rErr != nil {
				return
			}
		}
	}()

	// 用户按键 stdin -> 行缓冲审计 (同步阻断高危命令) -> PTY master
	go func() {
		buf := make([]byte, 1024)
		var lineBuf []byte
		inEsc := false
		for {
			n, rErr := os.Stdin.Read(buf)
			if n > 0 {
				var forward []byte
				for i := 0; i < n; i++ {
					b := buf[i]
					if inEsc {
						forward = append(forward, b)
						if (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || b == '~' {
							inEsc = false
						}
						continue
					}
					switch b {
					case 0x1b: // ESC
						inEsc = true
						forward = append(forward, b)
					case 0x03, 0x15: // Ctrl+C / Ctrl+U 清空当前行缓冲
						lineBuf = lineBuf[:0]
						forward = append(forward, b)
					case 0x7f, 0x08: // Backspace
						if len(lineBuf) > 0 {
							lineBuf = lineBuf[:len(lineBuf)-1]
						}
						forward = append(forward, b)
					case '\r', '\n':
						line := strings.TrimSpace(string(lineBuf))
						lineBuf = lineBuf[:0]
						if line != "" {
							if hit, matched := matcher.EvaluateCommandLine(line, cwd, SourceBSDPTYWrapper); matched {
								evType := EventCmdAlert
								if hit.Action == rules.ActionKill {
									evType = EventCmdBlock
								}
								emit(&Event{
									TsNs:     uint64(time.Now().UnixNano()),
									Type:     evType,
									Pid:      uint32(cmd.Process.Pid),
									LoginUID: uid,
									TTYName:  ttyName,
									Cmd:      &hit,
								})
								if hit.Action == rules.ActionKill {
									// 先把此前未刷出的字节跳过，发 Ctrl+U 清空子 Shell 输入行，绝不发送回车！
									forward = append(forward[:0], 0x15)
									banner := fmt.Sprintf("\r\n\x1b[1;31m[BSD-AUDIT BLOCKED] rule=%s binary=%s target=%s\x1b[0m\r\n",
										hit.RuleID, hit.Binary, hit.Target)
									_, _ = os.Stdout.WriteString(banner)
									emit(&Event{
										TsNs:     uint64(time.Now().UnixNano()),
										Type:     EventOutput,
										Pid:      uint32(cmd.Process.Pid),
										LoginUID: uid,
										TTYName:  ttyName,
										Data:     []byte(banner),
									})
									continue
								}
							}
						}
						forward = append(forward, b)
					default:
						if b >= 0x20 && len(lineBuf) < 4096 {
							lineBuf = append(lineBuf, b)
						}
						forward = append(forward, b)
					}
				}
				if len(forward) > 0 {
					if _, wErr := master.Write(forward); wErr != nil {
						return
					}
				}
			}
			if rErr != nil {
				return
			}
		}
	}()

	waitErr := cmd.Wait()
	_ = master.Close()
	<-outDone

	if waitErr != nil {
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) {
			return exitErr.ExitCode()
		}
		return 1
	}
	return 0
}

type eventTeeWriter struct {
	dst     io.Writer
	onWrite func([]byte)
}

func (w *eventTeeWriter) Write(p []byte) (int, error) {
	if len(p) > 0 && w.onWrite != nil {
		w.onWrite(p)
	}
	return w.dst.Write(p)
}

func makeStdinRaw(fd int) (*unix.Termios, error) {
	orig, err := getTermios(fd)
	if err != nil {
		return nil, err
	}
	raw := *orig
	raw.Iflag &^= unix.IGNBRK | unix.BRKINT | unix.PARMRK | unix.ISTRIP | unix.INLCR | unix.IGNCR | unix.ICRNL | unix.IXON
	raw.Oflag &^= unix.OPOST
	raw.Lflag &^= unix.ECHO | unix.ECHONL | unix.ICANON | unix.ISIG | unix.IEXTEN
	raw.Cflag &^= unix.CSIZE | unix.PARENB
	raw.Cflag |= unix.CS8
	raw.Cc[unix.VMIN] = 1
	raw.Cc[unix.VTIME] = 0
	if err := setTermios(fd, &raw); err != nil {
		return nil, err
	}
	return orig, nil
}
