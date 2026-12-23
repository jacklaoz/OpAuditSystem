//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"

	"op-audit/internal/rules"
	"op-audit/internal/sensor"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

// RuleSyncer 管理 Linux eBPF 内核双缓冲规则槽，实现 SIGHUP、Web 控制台与中心策略拉取的无撕裂原子热更新
type RuleSyncer struct {
	mu             sync.Mutex
	cmdMap         *ebpf.Map
	targetMap      *ebpf.Map
	vfsMap         *ebpf.Map
	exemptMap      *ebpf.Map
	execExemptMap  *ebpf.Map
	cfgMap         *ebpf.Map
	lsmExecActive  bool
	lsmVFSAttached bool
	initialized    bool
	activeBank     uint32
	lastRecEnabled bool
	lastLSMVFSOn   bool
	lastLSMScope   string
}

func NewRuleSyncer(cmdMap, targetMap, vfsMap, exemptMap, execExemptMap, cfgMap *ebpf.Map, lsmExecActive, lsmVFSAttached bool) *RuleSyncer {
	return &RuleSyncer{
		cmdMap:         cmdMap,
		targetMap:      targetMap,
		vfsMap:         vfsMap,
		exemptMap:      exemptMap,
		execExemptMap:  execExemptMap,
		cfgMap:         cfgMap,
		lsmExecActive:  lsmExecActive,
		lsmVFSAttached: lsmVFSAttached,
		lastLSMScope:   "login_or_tty",
	}
}

func (rs *RuleSyncer) Sync(cfg *rules.RuleConfig) error {
	rs.mu.Lock()
	defer rs.mu.Unlock()

	cmdRules, targetRules, cmdWarnings := rules.CompileRules(cfg)
	vfsRules, exempts, vfsWarnings := rules.CompileVFSRules(cfg)
	execExempts, execExemptWarnings := rules.CompileExecExemptions(cfg)
	allWarnings := append(append(cmdWarnings, vfsWarnings...), execExemptWarnings...)
	for _, w := range allWarnings {
		log.Printf("[WARN] %s", w)
	}

	nextBank := uint32(0)
	if rs.initialized {
		nextBank = 1 - rs.activeBank
	}

	tBase := nextBank * rules.MaxTargetRules
	for i, tr := range targetRules {
		key := tBase + uint32(i)
		if err := rs.targetMap.Put(key, &tr); err != nil {
			return fmt.Errorf("put target_rule[%d]: %w", key, err)
		}
	}
	var emptyTarget rules.TargetRule
	for i := len(targetRules); i < rules.MaxTargetRules; i++ {
		key := tBase + uint32(i)
		if err := rs.targetMap.Put(key, &emptyTarget); err != nil {
			return fmt.Errorf("clear target_rule[%d]: %w", key, err)
		}
	}

	cBase := nextBank * rules.MaxCmdRules
	for i, cr := range cmdRules {
		key := cBase + uint32(i)
		if err := rs.cmdMap.Put(key, &cr); err != nil {
			return fmt.Errorf("put cmd_rule[%d]: %w", key, err)
		}
	}
	var emptyCmd rules.CmdRule
	for i := len(cmdRules); i < rules.MaxCmdRules; i++ {
		key := cBase + uint32(i)
		if err := rs.cmdMap.Put(key, &emptyCmd); err != nil {
			return fmt.Errorf("clear cmd_rule[%d]: %w", key, err)
		}
	}

	vBase := nextBank * rules.MaxVFSRules
	for i, vr := range vfsRules {
		key := vBase + uint32(i)
		if err := rs.vfsMap.Put(key, &vr); err != nil {
			return fmt.Errorf("put vfs_rule[%d]: %w", key, err)
		}
	}
	var emptyVFS rules.VFSRule
	for i := len(vfsRules); i < rules.MaxVFSRules; i++ {
		key := vBase + uint32(i)
		if err := rs.vfsMap.Put(key, &emptyVFS); err != nil {
			return fmt.Errorf("clear vfs_rule[%d]: %w", key, err)
		}
	}

	eBase := nextBank * rules.MaxExemptComms
	for i, ec := range exempts {
		key := eBase + uint32(i)
		if err := rs.exemptMap.Put(key, &ec); err != nil {
			return fmt.Errorf("put exempt_comm[%d]: %w", key, err)
		}
	}
	var emptyExempt rules.ExemptComm
	for i := len(exempts); i < rules.MaxExemptComms; i++ {
		key := eBase + uint32(i)
		if err := rs.exemptMap.Put(key, &emptyExempt); err != nil {
			return fmt.Errorf("clear exempt_comm[%d]: %w", key, err)
		}
	}

	if rs.execExemptMap != nil {
		eeBase := nextBank * rules.MaxExecExemptions
		for i, ee := range execExempts {
			key := eeBase + uint32(i)
			if err := rs.execExemptMap.Put(key, &ee); err != nil {
				return fmt.Errorf("put exec_exemption[%d]: %w", key, err)
			}
		}
		var emptyExecExempt rules.ExecExemption
		for i := len(execExempts); i < rules.MaxExecExemptions; i++ {
			key := eeBase + uint32(i)
			if err := rs.execExemptMap.Put(key, &emptyExecExempt); err != nil {
				return fmt.Errorf("clear exec_exemption[%d]: %w", key, err)
			}
		}
	}

	recEnabled := uint32(0)
	if rules.BoolOrDefault(cfg.Recording.Enabled, true) {
		recEnabled = 1
	}
	lsmExec := uint32(0)
	if rs.lsmExecActive {
		lsmExec = 1
	}
	lsmVFS := uint32(0)
	if rs.lsmVFSAttached && rules.BoolOrDefault(cfg.LSM.VFSProtection, true) {
		lsmVFS = 1
	}
	lsmScope := rules.ParseLSMScope(cfg.LSM.Scope)

	rtCfg := rules.RuntimeConfig{
		ActiveBank:       nextBank,
		RecordingEnabled: recEnabled,
		LSMExecActive:    lsmExec,
		LSMVFSEnabled:    lsmVFS,
		LSMScope:         lsmScope,
	}
	if err := rs.cfgMap.Put(uint32(0), &rtCfg); err != nil {
		return fmt.Errorf("flip runtime_cfg bank=%d: %w", nextBank, err)
	}

	rs.activeBank = nextBank
	rs.initialized = true
	rs.lastRecEnabled = recEnabled == 1
	rs.lastLSMVFSOn = lsmVFS == 1
	rs.lastLSMScope = rules.LSMScopeString(lsmScope)

	log.Printf("[RULES SYNCED] bank=%d cmd_rules=%d target_rules=%d exec_exemptions=%d vfs_rules=%d exempt_comms=%d recording=%v lsm_exec=%v lsm_vfs=%v scope=%s",
		nextBank, len(cmdRules), len(targetRules), len(execExempts), len(vfsRules), len(exempts),
		rs.lastRecEnabled, rs.lsmExecActive, rs.lastLSMVFSOn, rs.lastLSMScope)
	return nil
}

func (rs *RuleSyncer) Snapshot() (recOn, lsmExec, lsmVFS bool, scope string) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	return rs.lastRecEnabled, rs.lsmExecActive, rs.lastLSMVFSOn, rs.lastLSMScope
}

// LinuxEBPFSensor 实现 HostSensor 接口：封装 Linux eBPF + BPF LSM (-EPERM) + fentry TTY 录制引擎
type LinuxEBPFSensor struct {
	opts          sensor.Options
	lsmMode       string
	kernelLSMList string

	mu            sync.Mutex
	coll          *ebpf.Collection
	links         []link.Link
	rd            *ringbuf.Reader
	syncer        *RuleSyncer
	attachedHooks []string
	wg            sync.WaitGroup
	closeOnce     sync.Once
}

func newPlatformSensor(opts sensor.Options) sensor.HostSensor {
	return &LinuxEBPFSensor{opts: opts}
}

func (s *LinuxEBPFSensor) Start(ctx context.Context, cfg *rules.RuleConfig, onEvent func(*sensor.Event)) error {
	lsmMode := rules.ParseLSMMode(cfg.LSM.Mode)
	if strings.TrimSpace(s.opts.LSMMode) != "" {
		lsmMode = rules.ParseLSMMode(s.opts.LSMMode)
	}
	s.lsmMode = lsmMode

	useLSM := false
	hasPathHooks := false
	lsmAvailable, activeList, lsmErr := rules.DetectBPFLSM("/sys/kernel/security/lsm")
	s.kernelLSMList = activeList
	if lsmMode != "disabled" {
		if lsmAvailable {
			useLSM = true
			hasPathHooks = rules.KernelHasBPFLSMPathHooks()
			log.Printf("[LSM] detected active BPF LSM (%s), CONFIG_SECURITY_PATH=%v", activeList, hasPathHooks)
		} else if lsmMode == "enforce" {
			return fmt.Errorf("[LSM] mode=enforce but 'bpf' is not active in /sys/kernel/security/lsm (active=%q, err=%v); please boot with lsm=...,bpf",
				activeList, lsmErr)
		} else {
			log.Printf("[LSM] BPF LSM unavailable (active=%q, err=%v); falling back to Tracepoint(SIGKILL) mode",
				activeList, lsmErr)
		}
	} else {
		log.Printf("[LSM] disabled by configuration; running in Tracepoint(SIGKILL) mode")
	}

	if err := rlimit.RemoveMemlock(); err != nil {
		return fmt.Errorf("remove memlock: %w", err)
	}

	spec, err := loadBpf()
	if err != nil {
		return fmt.Errorf("load bpf spec: %w", err)
	}
	rules.PrepareBPFSpec(spec, useLSM, hasPathHooks)

	coll, err := ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{})
	if err != nil {
		return fmt.Errorf("load bpf collection: %w", err)
	}
	s.coll = coll

	cleanupOnErr := func() {
		_ = s.Close()
	}

	lWrite, err := link.AttachTracing(link.TracingOptions{Program: coll.Programs["trace_pty_write"]})
	if err != nil {
		cleanupOnErr()
		return fmt.Errorf("attach pty_write: %w", err)
	}
	s.links = append(s.links, lWrite)
	s.attachedHooks = append(s.attachedHooks, "fentry/pty_write")

	lResize, err := link.AttachTracing(link.TracingOptions{Program: coll.Programs["trace_tty_resize"]})
	if err != nil {
		cleanupOnErr()
		return fmt.Errorf("attach tty_do_resize: %w", err)
	}
	s.links = append(s.links, lResize)
	s.attachedHooks = append(s.attachedHooks, "fentry/tty_do_resize")

	lsmExecActive := false
	lsmVFSAttached := false
	if useLSM {
		attachLSMProg := func(progName, label string, required bool) (bool, error) {
			prog := coll.Programs[progName]
			if prog == nil {
				return false, nil
			}
			l, err := link.AttachLSM(link.LSMOptions{Program: prog})
			if err != nil {
				if required {
					return false, fmt.Errorf("attach LSM %s failed: %w", progName, err)
				}
				log.Printf("[WARN] attach LSM %s failed: %v", progName, err)
				return false, nil
			}
			s.links = append(s.links, l)
			s.attachedHooks = append(s.attachedHooks, label)
			return true, nil
		}

		req := lsmMode == "enforce"
		ok, err := attachLSMProg("lsm_bprm_check", "lsm/bprm_check_security", req)
		if err != nil {
			cleanupOnErr()
			return err
		}
		lsmExecActive = ok

		vfsCount := 0
		for _, item := range []struct {
			prog  string
			label string
		}{
			{"lsm_file_open", "lsm/file_open"},
		} {
			ok, err := attachLSMProg(item.prog, item.label, req)
			if err != nil {
				cleanupOnErr()
				return err
			}
			if ok {
				vfsCount++
			}
		}
		if hasPathHooks {
			for _, item := range []struct{ prog, label string }{
				{"lsm_path_unlink", "lsm/path_unlink"},
				{"lsm_path_rmdir", "lsm/path_rmdir"},
			} {
				ok, err := attachLSMProg(item.prog, item.label, req)
				if err != nil {
					cleanupOnErr()
					return err
				}
				if ok {
					vfsCount++
				}
			}
		} else {
			for _, item := range []struct{ prog, label string }{
				{"lsm_inode_unlink", "lsm/inode_unlink"},
				{"lsm_inode_rmdir", "lsm/inode_rmdir"},
			} {
				ok, err := attachLSMProg(item.prog, item.label, req)
				if err != nil {
					cleanupOnErr()
					return err
				}
				if ok {
					vfsCount++
				}
			}
		}
		ok, err = attachLSMProg("lsm_inode_rename", "lsm/inode_rename", req)
		if err != nil {
			cleanupOnErr()
			return err
		}
		if ok {
			vfsCount++
		}
		lsmVFSAttached = vfsCount > 0
	}

	s.syncer = NewRuleSyncer(
		coll.Maps["cmd_rules_map"],
		coll.Maps["target_rules_map"],
		coll.Maps["vfs_rules_map"],
		coll.Maps["exempt_comms_map"],
		coll.Maps["exec_exemptions_map"],
		coll.Maps["runtime_cfg_map"],
		lsmExecActive,
		lsmVFSAttached,
	)
	if err := s.syncer.Sync(cfg); err != nil {
		cleanupOnErr()
		return fmt.Errorf("sync rules to BPF: %w", err)
	}

	lExecve, err := link.Tracepoint("syscalls", "sys_enter_execve", coll.Programs["trace_execve_guard"], nil)
	if err != nil {
		cleanupOnErr()
		return fmt.Errorf("attach tracepoint sys_enter_execve: %w", err)
	}
	s.links = append(s.links, lExecve)
	s.attachedHooks = append(s.attachedHooks, "tp/sys_enter_execve")

	lExecveat, err := link.Tracepoint("syscalls", "sys_enter_execveat", coll.Programs["trace_execveat_guard"], nil)
	if err != nil {
		cleanupOnErr()
		return fmt.Errorf("attach tracepoint sys_enter_execveat: %w", err)
	}
	s.links = append(s.links, lExecveat)
	s.attachedHooks = append(s.attachedHooks, "tp/sys_enter_execveat")

	rd, err := ringbuf.NewReader(coll.Maps["rb"])
	if err != nil {
		cleanupOnErr()
		return fmt.Errorf("open ringbuf: %w", err)
	}
	s.rd = rd

	go func() {
		<-ctx.Done()
		_ = rd.Close()
	}()

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		var ev TTYEvent
		for {
			record, err := rd.Read()
			if err != nil {
				if errors.Is(err, ringbuf.ErrClosed) {
					return
				}
				log.Printf("ringbuf read error: %v", err)
				continue
			}
			if err := parseEvent(record.RawSample, &ev); err != nil {
				log.Printf("parse event error: %v", err)
				continue
			}
			if onEvent != nil {
				dataCopy := append([]byte(nil), ev.Data...)
				sEv := &sensor.Event{
					TsNs:      ev.TsNs,
					Type:      ev.Type,
					Pid:       ev.Pid,
					LoginUID:  ev.LoginUID,
					MntNsInum: ev.MntNsInum,
					TTYName:   ev.TTYName,
					Cols:      ev.Cols,
					Rows:      ev.Rows,
					Data:      dataCopy,
				}
				if ev.Type == rules.EventCmdBlocked || ev.Type == rules.EventCmdAlert {
					if cp, cErr := parseCmdEventPayload(ev.Data); cErr == nil {
						sEv.Cmd = &sensor.CmdPayload{
							RuleID:   cp.RuleID,
							Binary:   cp.Binary,
							Target:   cp.Target,
							Action:   cp.Action,
							Severity: cp.Severity,
							Source:   cp.Source,
						}
					}
				}
				onEvent(sEv)
			}
		}
	}()
	return nil
}

func (s *LinuxEBPFSensor) SyncRules(cfg *rules.RuleConfig) error {
	if s.syncer == nil {
		return nil
	}
	return s.syncer.Sync(cfg)
}

func (s *LinuxEBPFSensor) Status() sensor.Status {
	recOn, execOn, vfsOn, scope := true, false, false, "login_or_tty"
	if s.syncer != nil {
		recOn, execOn, vfsOn, scope = s.syncer.Snapshot()
	}
	hooks := append([]string(nil), s.attachedHooks...)
	return sensor.Status{
		Backend:          "linux_ebpf",
		LSMMode:          s.lsmMode,
		LSMExecActive:    execOn,
		LSMVFSActive:     vfsOn,
		LSMScope:         scope,
		AttachedHooks:    hooks,
		RecordingEnabled: recOn,
		KernelSecurity:   s.kernelLSMList,
	}
}

func (s *LinuxEBPFSensor) Close() error {
	s.closeOnce.Do(func() {
		if s.rd != nil {
			_ = s.rd.Close()
		}
		s.wg.Wait()
		for i := len(s.links) - 1; i >= 0; i-- {
			_ = s.links[i].Close()
		}
		s.links = nil
		if s.coll != nil {
			s.coll.Close()
			s.coll = nil
		}
	})
	return nil
}
