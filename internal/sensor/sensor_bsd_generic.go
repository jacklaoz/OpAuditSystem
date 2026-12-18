//go:build openbsd || netbsd || darwin

package sensor

import (
	"context"
	"log"
	"runtime"
	"strings"
	"sync"

	"op-audit/internal/rules"
)

// GenericBSDSensor 面向 OpenBSD / NetBSD / Darwin 的 L1 轻量跨平台传感器：
//   - 运行本地 Unix Socket PTY Bridge 接收 sshd ForceCommand 同步阻断事件与录像帧
//   - 配合 Agent 反向 SSH 隧道 + pf(4) 防绕过策略形成完整审计闭环（零内核模块）
type GenericBSDSensor struct {
	opts    Options
	matcher *RuleMatcher

	mu       sync.RWMutex
	bridge   *PTYBridgeServer
	bridgeOn bool
	cancel   context.CancelFunc
}

func NewHostSensor(opts Options) HostSensor {
	return &GenericBSDSensor{
		opts:    opts,
		matcher: NewRuleMatcher(nil),
	}
}

func (s *GenericBSDSensor) Start(ctx context.Context, cfg *rules.RuleConfig, onEvent func(*Event)) error {
	s.matcher.Update(cfg)
	runCtx, cancel := context.WithCancel(ctx)
	s.mu.Lock()
	s.cancel = cancel
	s.mu.Unlock()

	if strings.TrimSpace(s.opts.PTYSocketPath) != "" {
		br, err := StartPTYBridgeServer(runCtx, s.opts.PTYSocketPath, onEvent)
		if err != nil {
			log.Printf("[BSD-PTY WARN] start PTY bridge %s failed: %v", s.opts.PTYSocketPath, err)
		} else if br != nil {
			s.mu.Lock()
			s.bridge = br
			s.bridgeOn = true
			s.mu.Unlock()
			log.Printf("[BSD-PTY] L1 ForceCommand PTY bridge listening on %s (os=%s)", s.opts.PTYSocketPath, runtime.GOOS)
		}
	}
	return nil
}

func (s *GenericBSDSensor) SyncRules(cfg *rules.RuleConfig) error {
	s.matcher.Update(cfg)
	return nil
}

func (s *GenericBSDSensor) Status() Status {
	s.mu.RLock()
	brOn := s.bridgeOn
	s.mu.RUnlock()

	var hooks []string
	if brOn {
		hooks = append(hooks, "bsd/pty_bridge")
	}
	hooks = append(hooks, "bsd/reverse_tunnel")

	return Status{
		Backend:          "bsd_pty_tunnel",
		LSMMode:          "bsd_pty_guard",
		LSMExecActive:    false,
		LSMVFSActive:     false,
		LSMScope:         s.matcher.LSMScope(),
		AttachedHooks:    hooks,
		RecordingEnabled: s.matcher.RecordingEnabled(),
		KernelSecurity:   runtime.GOOS + " ForceCommand+pf(4)",
	}
}

func (s *GenericBSDSensor) Close() error {
	s.mu.Lock()
	cancel := s.cancel
	br := s.bridge
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if br != nil {
		_ = br.Close()
	}
	return nil
}
