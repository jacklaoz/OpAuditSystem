package sensor

import (
	"context"

	"op-audit/internal/rules"
)

// 事件类型常量与内核态 BPF 协议保持完全一致，确保 Linux eBPF 与 BSD Sensor 共享同一套 SessionManager 和上报协议
const (
	EventOutput    uint32 = 1
	EventResize    uint32 = 2
	EventTruncated uint32 = 3
	EventCmdBlock  uint32 = 4
	EventCmdAlert  uint32 = 5
	EventVFSBlock  uint32 = 6
	EventVFSAlert  uint32 = 7
)

// 命令与文件审计事件来源枚举（与内核态 Source 保持一致并扩展 BSD 专属来源）
const (
	SourceTracepointExec uint8 = 1
	SourceLSMExec        uint8 = 2
	SourceLSMFileOpen    uint8 = 3
	SourceLSMUnlink      uint8 = 4
	SourceLSMRmdir       uint8 = 5
	SourceLSMRename      uint8 = 6
	SourceBSDAuditPipe   uint8 = 7 // FreeBSD OpenBSM (/dev/auditpipe)
	SourceBSDPTYWrapper  uint8 = 8 // BSD ForceCommand PTY 包装器同步拦截/审计
)

// CmdPayload 结构化命令或文件审计载荷
type CmdPayload struct {
	RuleID   string `json:"rule_id"`
	Binary   string `json:"binary"`
	Target   string `json:"target"`
	Action   uint8  `json:"action"`
	Severity uint8  `json:"severity"`
	Source   uint8  `json:"source"`
}

// Event 跨平台统一主机审计事件（由 Linux eBPF 或 BSD Sensor 产生，交由 SessionManager 录像与上报）
type Event struct {
	TsNs      uint64      `json:"ts_ns"`
	Type      uint32      `json:"type"`
	Pid       uint32      `json:"pid"`
	LoginUID  uint32      `json:"login_uid"`
	MntNsInum uint32      `json:"mnt_ns_inum"`
	TTYName   string      `json:"tty_name"`
	Cols      uint16      `json:"cols,omitempty"`
	Rows      uint16      `json:"rows,omitempty"`
	Data      []byte      `json:"data,omitempty"`
	Cmd       *CmdPayload `json:"cmd,omitempty"`
}

// Status 传感器实时运行时状态（供 Web 控制台及心跳上报展示）
type Status struct {
	Backend          string   `json:"backend"` // linux_ebpf | freebsd_bsm_snp | bsd_pty_tunnel
	LSMMode          string   `json:"lsm_mode"`
	LSMExecActive    bool     `json:"lsm_exec_active"`
	LSMVFSActive     bool     `json:"lsm_vfs_active"`
	LSMScope         string   `json:"lsm_scope"`
	AttachedHooks    []string `json:"attached_hooks"`
	RecordingEnabled bool     `json:"recording_enabled"`
	KernelSecurity   string   `json:"kernel_security"`
}

// Options 跨平台主机传感器启动配置
type Options struct {
	LSMMode       string // Linux: auto | enforce | disabled; BSD: auto | enforce (开启异步 SIGKILL) | disabled
	BSDAuditPipe  string // FreeBSD OpenBSM 管道路径，默认 /dev/auditpipe
	BSDEnableSnp  bool   // FreeBSD 是否启用 snp(4) 内核 TTY 旁路录像（需 kldload snp）
	BSDEnableKill bool   // FreeBSD 命中 BLOCK 规则时是否执行异步 SIGKILL 强杀
	PTYSocketPath string // 本地 Unix Domain Socket 路径，供 sshd ForceCommand pty-wrapper 回传事件与录像帧
}

// HostSensor 跨平台主机审计传感器抽象接口：
//   - Linux: eBPF + BPF LSM (-EPERM 同步阻断 + fentry TTY 录制)
//   - FreeBSD: L1 (ForceCommand PTY 桥接 + 反向隧道) + L2 (/dev/auditpipe OpenBSM + snp(4) 旁路录像)
//   - OpenBSD / NetBSD: L1 (ForceCommand PTY 桥接 + 反向隧道 + pf(4) 零信任防绕过)
type HostSensor interface {
	Start(ctx context.Context, cfg *rules.RuleConfig, onEvent func(*Event)) error
	SyncRules(cfg *rules.RuleConfig) error
	Status() Status
	Close() error
}

// SourceName 将事件来源 ID 转为可读标签
func SourceName(src uint8) string {
	switch src {
	case SourceLSMExec:
		return "lsm/bprm_check_security(-EPERM)"
	case SourceLSMFileOpen:
		return "lsm/file_open(-EPERM)"
	case SourceLSMUnlink:
		return "lsm/unlink(-EPERM)"
	case SourceLSMRmdir:
		return "lsm/rmdir(-EPERM)"
	case SourceLSMRename:
		return "lsm/rename(-EPERM)"
	case SourceTracepointExec:
		return "tp/execve"
	case SourceBSDAuditPipe:
		return "freebsd/auditpipe(OpenBSM)"
	case SourceBSDPTYWrapper:
		return "bsd/pty_wrapper(sync-block)"
	default:
		return "kernel"
	}
}
