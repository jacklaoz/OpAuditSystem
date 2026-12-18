//go:build freebsd

package sensor

import (
	"bufio"
	"context"
	"errors"
	"log"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"op-audit/internal/rules"

	"golang.org/x/sys/unix"
)

// FreeBSD <security/audit/audit_ioctl.h> 常量
const (
	// AUDITPIPE_SET_PRESELECT_MODE = _IOW('A', 6, int)
	auditpipeSetPreselectMode uintptr = 0x80044106
	// AUDITPIPE_SET_PRESELECT_FLAGS = _IOW('A', 8, struct au_mask) (8 bytes)
	auditpipeSetPreselectFlags uintptr = 0x80084108
	// AUDITPIPE_SET_QLIMIT = _IOW('A', 4, u_int)
	auditpipeSetQLimit uintptr = 0x80044104

	auditpipePreselectModeLocal int32 = 2
	// OpenBSM audit class bits: fw(0x02) | fd(0x20) | fm(0x10) | ex(0x40000000) | pc(0x80)
	auClassExecAndVFS uint32 = 0x400000b2
)

type freebsdAuMask struct {
	Success uint32
	Failure uint32
}

// FreeBSDSensor 组合 L1 (ForceCommand PTY 桥接) + L2 (/dev/auditpipe OpenBSM + snp(4) 旁路录像)
type FreeBSDSensor struct {
	opts    Options
	matcher *RuleMatcher

	mu          sync.RWMutex
	auditActive bool
	snpActive   bool
	bridgeOn    bool
	auditFile   *os.File
	bridge      *PTYBridgeServer
	snp         *freebsdSnpWatcher
	cancel      context.CancelFunc
	wg          sync.WaitGroup
}

func NewHostSensor(opts Options) HostSensor {
	if strings.TrimSpace(opts.BSDAuditPipe) == "" {
		opts.BSDAuditPipe = "/dev/auditpipe"
	}
	if strings.EqualFold(strings.TrimSpace(opts.LSMMode), "enforce") {
		opts.BSDEnableKill = true
	}
	return &FreeBSDSensor{
		opts:    opts,
		matcher: NewRuleMatcher(nil),
	}
}

func (s *FreeBSDSensor) Start(ctx context.Context, cfg *rules.RuleConfig, onEvent func(*Event)) error {
	s.matcher.Update(cfg)
	runCtx, cancel := context.WithCancel(ctx)
	s.mu.Lock()
	s.cancel = cancel
	s.mu.Unlock()

	// 1. 启动 L1 PTY Bridge（供 sshd ForceCommand 实时同步拦截并上报）
	if strings.TrimSpace(s.opts.PTYSocketPath) != "" {
		br, err := StartPTYBridgeServer(runCtx, s.opts.PTYSocketPath, onEvent)
		if err != nil {
			log.Printf("[BSD-PTY WARN] start PTY bridge %s failed: %v", s.opts.PTYSocketPath, err)
		} else if br != nil {
			s.mu.Lock()
			s.bridge = br
			s.bridgeOn = true
			s.mu.Unlock()
			log.Printf("[BSD-PTY] L1 ForceCommand PTY bridge listening on %s", s.opts.PTYSocketPath)
		}
	}

	// 2. 启动 L2 FreeBSD OpenBSM (/dev/auditpipe) 进程与敏感文件内核审计流
	if af, err := s.openAuditPipe(); err != nil {
		log.Printf("[BSD-BSM WARN] open %s failed (%v); running in L1 PTY+Tunnel mode (hint: run as root with auditd enabled)",
			s.opts.BSDAuditPipe, err)
	} else {
		s.mu.Lock()
		s.auditFile = af
		s.auditActive = true
		s.mu.Unlock()
		log.Printf("[BSD-BSM] L2 OpenBSM /dev/auditpipe active (async_kill=%v)", s.opts.BSDEnableKill)

		s.wg.Add(1)
		go s.readAuditPipeLoop(runCtx, af, onEvent)
	}

	// 3. 启动 L2 FreeBSD snp(4) 宿主机 TTY 旁路录像
	if s.opts.BSDEnableSnp {
		w := newFreeBSDSnpWatcher(s.matcher, onEvent)
		w.Start(runCtx)
		s.mu.Lock()
		s.snp = w
		s.snpActive = w.Available()
		s.mu.Unlock()
	}

	return nil
}

func (s *FreeBSDSensor) openAuditPipe() (*os.File, error) {
	f, err := os.OpenFile(s.opts.BSDAuditPipe, os.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	mode := auditpipePreselectModeLocal
	_, _, _ = unix.Syscall(unix.SYS_IOCTL, f.Fd(), auditpipeSetPreselectMode, uintptr(unsafe.Pointer(&mode)))

	mask := freebsdAuMask{Success: auClassExecAndVFS, Failure: auClassExecAndVFS}
	_, _, _ = unix.Syscall(unix.SYS_IOCTL, f.Fd(), auditpipeSetPreselectFlags, uintptr(unsafe.Pointer(&mask)))

	qlim := uint32(1024)
	_, _, _ = unix.Syscall(unix.SYS_IOCTL, f.Fd(), auditpipeSetQLimit, uintptr(unsafe.Pointer(&qlim)))
	return f, nil
}

func (s *FreeBSDSensor) readAuditPipeLoop(ctx context.Context, f *os.File, onEvent func(*Event)) {
	defer s.wg.Done()
	selfPID := uint32(os.Getpid())

	go func() {
		<-ctx.Done()
		_ = f.Close()
	}()

	br := bufio.NewReaderSize(f, 64*1024)
	for {
		rec, err := ReadNextBSMRecord(br)
		if err != nil {
			select {
			case <-ctx.Done():
				return
			default:
			}
			if errors.Is(err, os.ErrClosed) {
				return
			}
			time.Sleep(50 * time.Millisecond)
			continue
		}
		if rec.PID == selfPID {
			continue
		}
		ev, matched := EvaluateBSMRecord(rec, s.matcher)
		if !matched {
			continue
		}
		// 若配置开启异步强杀 (lsm-mode=enforce / -bsd-kill)，对非系统关键进程发 SIGKILL
		if s.opts.BSDEnableKill && ev.Cmd != nil && ev.Cmd.Action == rules.ActionKill && rec.PID > 1 && rec.PID != selfPID {
			_ = syscall.Kill(int(rec.PID), syscall.SIGKILL)
		}
		if onEvent != nil {
			onEvent(ev)
		}
	}
}

func (s *FreeBSDSensor) SyncRules(cfg *rules.RuleConfig) error {
	s.matcher.Update(cfg)
	return nil
}

func (s *FreeBSDSensor) Status() Status {
	s.mu.RLock()
	auditOn := s.auditActive
	snpOn := s.snpActive
	brOn := s.bridgeOn
	s.mu.RUnlock()

	var hooks []string
	if auditOn {
		hooks = append(hooks, "freebsd/auditpipe(OpenBSM)")
	}
	if snpOn {
		hooks = append(hooks, "freebsd/snp(4)")
	}
	if brOn {
		hooks = append(hooks, "bsd/pty_bridge")
	}
	hooks = append(hooks, "bsd/reverse_tunnel")

	modeStr := "bsd_pty_guard"
	backend := "bsd_pty_tunnel"
	if auditOn {
		backend = "freebsd_bsm_snp"
		modeStr = "freebsd_auditpipe"
		if s.opts.BSDEnableKill {
			modeStr = "freebsd_auditpipe(sigkill)"
		}
	}

	return Status{
		Backend:          backend,
		LSMMode:          modeStr,
		LSMExecActive:    false, // 诚实上报：auditpipe 属于异步检测而非内核同步 LSM
		LSMVFSActive:     false,
		LSMScope:         s.matcher.LSMScope(),
		AttachedHooks:    hooks,
		RecordingEnabled: s.matcher.RecordingEnabled(),
		KernelSecurity:   "FreeBSD OpenBSM/snp(4)",
	}
}

func (s *FreeBSDSensor) Close() error {
	s.mu.Lock()
	cancel := s.cancel
	af := s.auditFile
	br := s.bridge
	snp := s.snp
	s.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if af != nil {
		_ = af.Close()
	}
	if br != nil {
		_ = br.Close()
	}
	if snp != nil {
		snp.Wait()
	}
	s.wg.Wait()
	return nil
}
