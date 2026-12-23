package rules

import (
	"fmt"
	"os"
	"path"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"gopkg.in/yaml.v3"
)

const (
	EventTTYWrite   = 1
	EventTTYResize  = 2
	EventTruncated  = 3
	EventCmdBlocked = 4
	EventCmdAlert   = 5

	SrcTPExec       = 1
	SrcLSMExec      = 2
	SrcLSMVFSOpen   = 3
	SrcLSMVFSUnlink  = 4
	SrcLSMVFSRmdir   = 5
	SrcLSMVFSRename  = 6
	SrcBSDAuditPipe  = 7
	SrcBSDPTYWrapper = 8

	ActionNone  = 0
	ActionAlert = 1
	ActionKill  = 2

	BinMatchExact  = 0
	BinMatchPrefix = 1

	TargetMatchExact      = 0
	TargetMatchPathPrefix = 1
	TargetMatchRawPrefix  = 2

	SevLow      = 1
	SevMedium   = 2
	SevHigh     = 3
	SevCritical = 4

	LSMScopeTTYOnly    = 0
	LSMScopeLoginOrTTY = 1
	LSMScopeAll        = 2

	RuleFlagRequireRecursive = 1 << 0
	RuleFlagRequireForce     = 1 << 1
	RuleFlagRequireFlush     = 1 << 2
	RuleFlagAnyTarget        = 1 << 3
	RuleFlagMatchDDOf        = 1 << 4

	VFSOpWrite  = 1 << 0
	VFSOpUnlink = 1 << 1
	VFSOpRename = 1 << 2

	HeaderSize          = 64
	MaxChunkSize        = 1024
	MaxArgLen           = 64
	MaxBinLen           = 32
	MaxRuleIDLen        = 24
	MaxCmdRules         = 32
	MaxTargetRules      = 64
	MaxTargetsPerRule   = 16
	MaxVFSRules         = 32
	MaxExemptComms      = 16
	MaxExecExemptions   = 16
	TaskCommLenBPF      = 16
	CmdEventPayloadSize = 124
)

// RuleConfig 对应 rules.yaml
type RuleConfig struct {
	Version   string `yaml:"version" json:"version"`
	Recording struct {
		Enabled       *bool  `yaml:"enabled" json:"enabled"`
		OutputDir     string `yaml:"output_dir" json:"output_dir"`
		Format        string `yaml:"format" json:"format"`
		IdleTimeout   string `yaml:"idle_timeout" json:"idle_timeout"`
		FlushInterval string `yaml:"flush_interval" json:"flush_interval"`
	} `yaml:"recording" json:"recording"`
	LSM struct {
		Mode          string   `yaml:"mode" json:"mode"`
		VFSProtection *bool    `yaml:"vfs_protection" json:"vfs_protection"`
		Scope         string   `yaml:"scope" json:"scope"`
		ExemptComms   []string `yaml:"exempt_comms" json:"exempt_comms"`
	} `yaml:"lsm" json:"lsm"`
	CommandRules   []CommandRuleConfig   `yaml:"command_rules" json:"command_rules"`
	ExecExemptions []ExecExemptionConfig `yaml:"exec_exemptions,omitempty" json:"exec_exemptions,omitempty"`
	VFSRules       []VFSRuleConfig       `yaml:"vfs_rules" json:"vfs_rules"`
	Alerting     struct {
		InjectTTYBanner *bool `yaml:"inject_tty_banner" json:"inject_tty_banner"`
		LogNonTTYBlocks *bool `yaml:"log_non_tty_blocks" json:"log_non_tty_blocks"`
	} `yaml:"alerting" json:"alerting"`
}

type CommandRuleConfig struct {
	ID                   string             `yaml:"id" json:"id"`
	Name                 string             `yaml:"name" json:"name"`
	Enabled              bool               `yaml:"enabled" json:"enabled"`
	Binary               string             `yaml:"binary,omitempty" json:"binary,omitempty"`
	Binaries             []string           `yaml:"binaries,omitempty" json:"binaries,omitempty"`
	BinaryMatch          string             `yaml:"binary_match,omitempty" json:"binary_match,omitempty"`
	RequireRecursiveFlag bool               `yaml:"require_recursive_flag,omitempty" json:"require_recursive_flag,omitempty"`
	RequireForceFlag     bool               `yaml:"require_force_flag,omitempty" json:"require_force_flag,omitempty"`
	RequireFlushFlag     bool               `yaml:"require_flush_flag,omitempty" json:"require_flush_flag,omitempty"`
	MatchDDOf            bool               `yaml:"match_dd_of,omitempty" json:"match_dd_of,omitempty"`
	Action               string             `yaml:"action" json:"action"`
	Severity             string             `yaml:"severity" json:"severity"`
	Targets              []TargetRuleConfig `yaml:"targets,omitempty" json:"targets,omitempty"`
}

type ExecExemptionConfig struct {
	ID          string             `yaml:"id" json:"id"`
	Name        string             `yaml:"name" json:"name"`
	Enabled     bool               `yaml:"enabled" json:"enabled"`
	CallerPath  string             `yaml:"caller_path" json:"caller_path"`
	Binary      string             `yaml:"binary,omitempty" json:"binary,omitempty"`
	Binaries    []string           `yaml:"binaries,omitempty" json:"binaries,omitempty"`
	BinaryMatch string             `yaml:"binary_match,omitempty" json:"binary_match,omitempty"`
	Targets     []TargetRuleConfig `yaml:"targets" json:"targets"`
}

type VFSRuleConfig struct {
	ID       string             `yaml:"id" json:"id"`
	Name     string             `yaml:"name" json:"name"`
	Enabled  bool               `yaml:"enabled" json:"enabled"`
	Ops      []string           `yaml:"ops" json:"ops"`
	Action   string             `yaml:"action" json:"action"`
	Severity string             `yaml:"severity" json:"severity"`
	Targets  []TargetRuleConfig `yaml:"targets" json:"targets"`
}

type TargetRuleConfig struct {
	Path      string `yaml:"path" json:"path"`
	MatchMode string `yaml:"match_mode" json:"match_mode"`
}

// 与 bpf/tty_rec.h 中 struct runtime_config 严格对齐 (24 bytes)
type RuntimeConfig struct {
	ActiveBank       uint32
	RecordingEnabled uint32
	LSMExecActive    uint32
	LSMVFSEnabled    uint32
	LSMScope         uint32
	Pad              uint32
}

// 与 bpf/tty_rec.h 中 struct cmd_rule 严格对齐 (72 bytes)
type CmdRule struct {
	Binary      [MaxBinLen]byte
	RuleID      [MaxRuleIDLen]byte
	BinaryLen   uint16
	TargetStart uint16
	TargetCount uint16
	BinaryMatch uint8
	Action      uint8
	Severity    uint8
	Pad         [3]byte
	Flags       uint32
}

// 与 bpf/tty_rec.h 中 struct target_rule 严格对齐 (72 bytes)
type TargetRule struct {
	Path      [MaxArgLen]byte
	Len       uint16
	MatchMode uint8
	Pad       [5]byte
}

// 与 bpf/tty_rec.h 中 struct vfs_rule 严格对齐 (96 bytes)
type VFSRule struct {
	Path      [MaxArgLen]byte
	RuleID    [MaxRuleIDLen]byte
	Len       uint16
	MatchMode uint8
	OpsMask   uint8
	Action    uint8
	Severity  uint8
	Pad       [2]byte
}

// 与 bpf/tty_rec.h 中 struct exempt_comm 严格对齐 (20 bytes)
type ExemptComm struct {
	Comm [TaskCommLenBPF]byte
	Len  uint32
}

// 与 bpf/tty_rec.h 中 struct exec_exemption 严格对齐 (168 bytes)
type ExecExemption struct {
	CallerPath  [MaxArgLen]byte
	Target      [MaxArgLen]byte
	Binary      [MaxBinLen]byte
	CallerLen   uint16
	TargetLen   uint16
	BinaryLen   uint8
	BinaryMatch uint8
	TargetMode  uint8
	Pad         uint8
}

func BoolOrDefault(v *bool, def bool) bool {
	if v == nil {
		return def
	}
	return *v
}

func LoadConfig(cfgPath string) (*RuleConfig, error) {
	data, err := os.ReadFile(cfgPath)
	if err != nil {
		return nil, err
	}
	return ParseConfigYAML(data)
}

func ParseConfigYAML(data []byte) (*RuleConfig, error) {
	var cfg RuleConfig
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func MarshalConfigYAML(cfg *RuleConfig) ([]byte, error) {
	return yaml.Marshal(cfg)
}

func ParseAction(s string) uint8 {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "KILL", "BLOCK", "DENY", "EPERM":
		return ActionKill
	case "ALERT", "AUDIT", "WARN":
		return ActionAlert
	default:
		return ActionNone
	}
}

func ActionString(action uint8) string {
	switch action {
	case ActionKill:
		return "KILL"
	case ActionAlert:
		return "ALERT"
	default:
		return "NONE"
	}
}

func ParseSeverity(s string) uint8 {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "LOW":
		return SevLow
	case "MEDIUM":
		return SevMedium
	case "CRITICAL":
		return SevCritical
	case "HIGH", "":
		return SevHigh
	default:
		return SevHigh
	}
}

func SeverityString(sev uint8) string {
	switch sev {
	case SevLow:
		return "LOW"
	case SevMedium:
		return "MEDIUM"
	case SevHigh:
		return "HIGH"
	case SevCritical:
		return "CRITICAL"
	default:
		return "UNKNOWN"
	}
}

func SourceString(src, action uint8) string {
	verb := "ALERT"
	if action == ActionKill {
		if src == SrcTPExec {
			verb = "SIGKILL"
		} else {
			verb = "EPERM"
		}
	}
	switch src {
	case SrcTPExec:
		return "tp:exec(" + verb + ")"
	case SrcLSMExec:
		return "lsm:bprm_check(" + verb + ")"
	case SrcLSMVFSOpen:
		return "lsm:file_open(" + verb + ")"
	case SrcLSMVFSUnlink:
		return "lsm:unlink(" + verb + ")"
	case SrcLSMVFSRmdir:
		return "lsm:rmdir(" + verb + ")"
	case SrcLSMVFSRename:
		return "lsm:rename(" + verb + ")"
	case SrcBSDAuditPipe:
		if action == ActionKill {
			return "bsd:auditpipe(BLOCK)"
		}
		return "bsd:auditpipe(ALERT)"
	case SrcBSDPTYWrapper:
		if action == ActionKill {
			return "bsd:pty_wrapper(BLOCK)"
		}
		return "bsd:pty_wrapper(ALERT)"
	default:
		return "ebpf(" + verb + ")"
	}
}

func ParseLSMMode(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "enforce", "required", "force":
		return "enforce"
	case "disabled", "off", "false", "none":
		return "disabled"
	default:
		return "auto"
	}
}

func ParseLSMScope(s string) uint32 {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "tty_only", "tty":
		return LSMScopeTTYOnly
	case "all", "global":
		return LSMScopeAll
	default:
		return LSMScopeLoginOrTTY
	}
}

func LSMScopeString(scope uint32) string {
	switch scope {
	case LSMScopeTTYOnly:
		return "tty_only"
	case LSMScopeAll:
		return "all"
	default:
		return "login_or_tty"
	}
}

func ParseVFSOps(ops []string) uint8 {
	var mask uint8
	for _, op := range ops {
		switch strings.ToLower(strings.TrimSpace(op)) {
		case "write", "open", "open_write":
			mask |= VFSOpWrite
		case "unlink", "rmdir", "delete", "rm":
			mask |= VFSOpUnlink
		case "rename", "move", "mv":
			mask |= VFSOpRename
		case "all", "*":
			mask |= VFSOpWrite | VFSOpUnlink | VFSOpRename
		}
	}
	return mask
}

func ParseTargetMatchMode(s string, normPath string) uint8 {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "exact":
		return TargetMatchExact
	case "raw_prefix", "raw-prefix", "rawprefix":
		return TargetMatchRawPrefix
	case "prefix", "":
		if normPath == "/" && strings.TrimSpace(s) == "" {
			return TargetMatchExact
		}
		return TargetMatchPathPrefix
	default:
		return TargetMatchPathPrefix
	}
}

func NormalizeRulePath(raw string, matchMode uint8) string {
	p := strings.TrimSpace(raw)
	if p == "" {
		return ""
	}
	if matchMode == TargetMatchRawPrefix {
		for strings.Contains(p, "//") {
			p = strings.ReplaceAll(p, "//", "/")
		}
		return p
	}
	return path.Clean(p)
}

func ParseBinaryPattern(raw string, defaultMode string) (name string, mode uint8) {
	p := strings.TrimSpace(raw)
	if p == "" {
		return "", BinMatchExact
	}
	if strings.HasSuffix(p, "*") {
		p = strings.TrimSuffix(p, "*")
		return p, BinMatchPrefix
	}
	if strings.EqualFold(strings.TrimSpace(defaultMode), "prefix") {
		return p, BinMatchPrefix
	}
	return p, BinMatchExact
}

// DetectBPFLSM 检测宿主机内核是否已启用 bpf LSM
func DetectBPFLSM(lsmFilePath string) (enabled bool, activeList string, err error) {
	data, err := os.ReadFile(lsmFilePath)
	if err != nil {
		return false, "", err
	}
	activeList = strings.TrimSpace(string(data))
	for _, item := range strings.Split(activeList, ",") {
		if strings.TrimSpace(item) == "bpf" {
			return true, activeList, nil
		}
	}
	return false, activeList, nil
}

// KernelHasBPFLSMPathHooks 检查内核 BTF 是否包含 path_unlink / path_rmdir 钩子
func KernelHasBPFLSMPathHooks() bool {
	kspec, err := btf.LoadKernelSpec()
	if err != nil {
		return false
	}
	if _, err := kspec.AnyTypeByName("bpf_lsm_path_unlink"); err != nil {
		return false
	}
	if _, err := kspec.AnyTypeByName("bpf_lsm_path_rmdir"); err != nil {
		return false
	}
	return true
}

// PrepareBPFSpec 按当前内核 LSM 与 CONFIG_SECURITY_PATH 支持情况动态裁剪待加载 eBPF 程序
func PrepareBPFSpec(spec *ebpf.CollectionSpec, useLSM, hasPathHooks bool) {
	allLSMProgs := []string{
		"lsm_bprm_check",
		"lsm_file_open",
		"lsm_path_unlink",
		"lsm_path_rmdir",
		"lsm_inode_unlink",
		"lsm_inode_rmdir",
		"lsm_inode_rename",
	}
	if !useLSM {
		for _, name := range allLSMProgs {
			delete(spec.Programs, name)
		}
		return
	}

	if hasPathHooks {
		delete(spec.Programs, "lsm_inode_unlink")
		delete(spec.Programs, "lsm_inode_rmdir")
	} else {
		delete(spec.Programs, "lsm_path_unlink")
		delete(spec.Programs, "lsm_path_rmdir")
	}
}

// CompileRules 将 YAML 命令策略编译为内核态 cmd_rules 与 target_rules
func CompileRules(cfg *RuleConfig) ([]CmdRule, []TargetRule, []string) {
	var (
		cmdRules    []CmdRule
		targetRules []TargetRule
		warnings    []string
	)

	for _, cr := range cfg.CommandRules {
		if !cr.Enabled {
			continue
		}
		action := ParseAction(cr.Action)
		if action == ActionNone {
			warnings = append(warnings, fmt.Sprintf("rule %q has unsupported action %q, skipping", cr.ID, cr.Action))
			continue
		}
		severity := ParseSeverity(cr.Severity)

		var binRaw []string
		if strings.TrimSpace(cr.Binary) != "" {
			binRaw = append(binRaw, cr.Binary)
		}
		binRaw = append(binRaw, cr.Binaries...)

		seenBin := make(map[string]struct{}, len(binRaw))
		type binSpec struct {
			name string
			mode uint8
		}
		var bins []binSpec
		for _, raw := range binRaw {
			bname, bmode := ParseBinaryPattern(raw, cr.BinaryMatch)
			if bname == "" {
				continue
			}
			if len(bname) >= MaxBinLen {
				warnings = append(warnings, fmt.Sprintf("rule %q binary %q too long (>=%d), skipping", cr.ID, bname, MaxBinLen))
				continue
			}
			dedupKey := fmt.Sprintf("%d:%s", bmode, bname)
			if _, dup := seenBin[dedupKey]; dup {
				continue
			}
			seenBin[dedupKey] = struct{}{}
			bins = append(bins, binSpec{name: bname, mode: bmode})
		}
		if len(bins) == 0 {
			warnings = append(warnings, fmt.Sprintf("rule %q has no valid binaries, skipping", cr.ID))
			continue
		}

		var compiledTargets []TargetRule
		for _, t := range cr.Targets {
			rawMode := ParseTargetMatchMode(t.MatchMode, strings.TrimSpace(t.Path))
			norm := NormalizeRulePath(t.Path, rawMode)
			if norm == "" {
				continue
			}
			if len(norm) >= MaxArgLen {
				warnings = append(warnings, fmt.Sprintf("rule %q target %q too long (>=%d), skipping", cr.ID, norm, MaxArgLen))
				continue
			}
			mode := ParseTargetMatchMode(t.MatchMode, norm)
			var tr TargetRule
			copy(tr.Path[:], norm)
			tr.Len = uint16(len(norm))
			tr.MatchMode = mode
			compiledTargets = append(compiledTargets, tr)
		}

		var baseFlags uint32
		if cr.RequireRecursiveFlag {
			baseFlags |= RuleFlagRequireRecursive
		}
		if cr.RequireForceFlag {
			baseFlags |= RuleFlagRequireForce
		}
		if cr.RequireFlushFlag {
			baseFlags |= RuleFlagRequireFlush
		}
		if cr.MatchDDOf {
			baseFlags |= RuleFlagMatchDDOf
		}

		if len(compiledTargets) == 0 {
			if len(cr.Targets) > 0 {
				warnings = append(warnings, fmt.Sprintf("rule %q had no valid targets after filtering, skipping", cr.ID))
				continue
			}
			flags := baseFlags | RuleFlagAnyTarget
			for _, b := range bins {
				if len(cmdRules) >= MaxCmdRules {
					warnings = append(warnings, fmt.Sprintf("reached max cmd rules (%d), skipping %s/%s", MaxCmdRules, cr.ID, b.name))
					break
				}
				var rule CmdRule
				copy(rule.Binary[:], b.name)
				copy(rule.RuleID[:], cr.ID)
				rule.BinaryLen = uint16(len(b.name))
				rule.BinaryMatch = b.mode
				rule.Action = action
				rule.Severity = severity
				rule.Flags = flags
				cmdRules = append(cmdRules, rule)
			}
			continue
		}

		for chunkStart := 0; chunkStart < len(compiledTargets); chunkStart += MaxTargetsPerRule {
			chunkEnd := chunkStart + MaxTargetsPerRule
			if chunkEnd > len(compiledTargets) {
				chunkEnd = len(compiledTargets)
			}
			chunk := compiledTargets[chunkStart:chunkEnd]
			if len(targetRules)+len(chunk) > MaxTargetRules {
				avail := MaxTargetRules - len(targetRules)
				if avail <= 0 {
					warnings = append(warnings, fmt.Sprintf("reached max target rules (%d), skipping remaining targets of %s", MaxTargetRules, cr.ID))
					break
				}
				warnings = append(warnings, fmt.Sprintf("reached max target rules (%d), truncating targets of %s", MaxTargetRules, cr.ID))
				chunk = chunk[:avail]
			}

			tStart := uint16(len(targetRules))
			targetRules = append(targetRules, chunk...)
			tCount := uint16(len(chunk))

			for _, b := range bins {
				if len(cmdRules) >= MaxCmdRules {
					warnings = append(warnings, fmt.Sprintf("reached max cmd rules (%d), skipping %s/%s", MaxCmdRules, cr.ID, b.name))
					break
				}
				var rule CmdRule
				copy(rule.Binary[:], b.name)
				copy(rule.RuleID[:], cr.ID)
				rule.BinaryLen = uint16(len(b.name))
				rule.TargetStart = tStart
				rule.TargetCount = tCount
				rule.BinaryMatch = b.mode
				rule.Action = action
				rule.Severity = severity
				rule.Flags = baseFlags
				cmdRules = append(cmdRules, rule)
			}
		}
	}

	return cmdRules, targetRules, warnings
}

// CompileVFSRules 将 YAML 中 BPF LSM VFS 对象防护策略及豁免进程列表编译为内核结构体
func CompileVFSRules(cfg *RuleConfig) ([]VFSRule, []ExemptComm, []string) {
	var (
		vfsRules []VFSRule
		exempts  []ExemptComm
		warnings []string
	)

	for _, vr := range cfg.VFSRules {
		if !vr.Enabled {
			continue
		}
		action := ParseAction(vr.Action)
		if action == ActionNone {
			warnings = append(warnings, fmt.Sprintf("vfs_rule %q has unsupported action %q, skipping", vr.ID, vr.Action))
			continue
		}
		opsMask := ParseVFSOps(vr.Ops)
		if opsMask == 0 {
			warnings = append(warnings, fmt.Sprintf("vfs_rule %q has no valid ops, skipping", vr.ID))
			continue
		}
		severity := ParseSeverity(vr.Severity)

		for _, t := range vr.Targets {
			if len(vfsRules) >= MaxVFSRules {
				warnings = append(warnings, fmt.Sprintf("reached max vfs rules (%d), skipping remaining targets of %s", MaxVFSRules, vr.ID))
				break
			}
			rawMode := ParseTargetMatchMode(t.MatchMode, strings.TrimSpace(t.Path))
			norm := NormalizeRulePath(t.Path, rawMode)
			if norm == "" {
				continue
			}
			if len(norm) >= MaxArgLen {
				warnings = append(warnings, fmt.Sprintf("vfs_rule %q target %q too long (>=%d), skipping", vr.ID, norm, MaxArgLen))
				continue
			}
			mode := ParseTargetMatchMode(t.MatchMode, norm)
			var rule VFSRule
			copy(rule.Path[:], norm)
			copy(rule.RuleID[:], vr.ID)
			rule.Len = uint16(len(norm))
			rule.MatchMode = mode
			rule.OpsMask = opsMask
			rule.Action = action
			rule.Severity = severity
			vfsRules = append(vfsRules, rule)
		}
	}

	seenComm := make(map[string]struct{}, len(cfg.LSM.ExemptComms))
	for _, raw := range cfg.LSM.ExemptComms {
		c := strings.TrimSpace(raw)
		if c == "" {
			continue
		}
		if len(c) >= TaskCommLenBPF {
			warnings = append(warnings, fmt.Sprintf("exempt_comm %q exceeds kernel TASK_COMM_LEN-1 (%d), truncating", c, TaskCommLenBPF-1))
			c = c[:TaskCommLenBPF-1]
		}
		if _, dup := seenComm[c]; dup {
			continue
		}
		seenComm[c] = struct{}{}
		if len(exempts) >= MaxExemptComms {
			warnings = append(warnings, fmt.Sprintf("reached max exempt comms (%d), skipping %q", MaxExemptComms, c))
			break
		}
		var ec ExemptComm
		copy(ec.Comm[:], c)
		ec.Len = uint32(len(c))
		exempts = append(exempts, ec)
	}

	return vfsRules, exempts, warnings
}

// CompileExecExemptions 将 YAML 中的命令级受控豁免（调用方 exe_file + 命令 + 目标）编译为内核结构体
func CompileExecExemptions(cfg *RuleConfig) ([]ExecExemption, []string) {
	var (
		exempts  []ExecExemption
		warnings []string
	)
	if cfg == nil {
		return nil, nil
	}

	for _, ex := range cfg.ExecExemptions {
		if !ex.Enabled {
			continue
		}
		caller := strings.TrimSpace(ex.CallerPath)
		if caller == "" || !strings.HasPrefix(caller, "/") {
			warnings = append(warnings, fmt.Sprintf("exec_exemption %q caller_path %q must be an absolute path, skipping", ex.ID, ex.CallerPath))
			continue
		}
		caller = path.Clean(caller)
		if len(caller) >= MaxArgLen {
			warnings = append(warnings, fmt.Sprintf("exec_exemption %q caller_path %q too long (>=%d), skipping", ex.ID, caller, MaxArgLen))
			continue
		}

		var binRaw []string
		if strings.TrimSpace(ex.Binary) != "" {
			binRaw = append(binRaw, ex.Binary)
		}
		binRaw = append(binRaw, ex.Binaries...)

		seenBin := make(map[string]struct{}, len(binRaw))
		type binSpec struct {
			name string
			mode uint8
		}
		var bins []binSpec
		for _, raw := range binRaw {
			bname, bmode := ParseBinaryPattern(raw, ex.BinaryMatch)
			if bname == "" {
				continue
			}
			if len(bname) >= MaxBinLen {
				warnings = append(warnings, fmt.Sprintf("exec_exemption %q binary %q too long (>=%d), skipping", ex.ID, bname, MaxBinLen))
				continue
			}
			key := fmt.Sprintf("%d:%s", bmode, bname)
			if _, dup := seenBin[key]; dup {
				continue
			}
			seenBin[key] = struct{}{}
			bins = append(bins, binSpec{name: bname, mode: bmode})
		}
		if len(bins) == 0 {
			warnings = append(warnings, fmt.Sprintf("exec_exemption %q has no valid binaries, skipping", ex.ID))
			continue
		}

		validTargets := 0
		for _, t := range ex.Targets {
			rawMode := ParseTargetMatchMode(t.MatchMode, strings.TrimSpace(t.Path))
			norm := NormalizeRulePath(t.Path, rawMode)
			if norm == "" {
				continue
			}
			if len(norm) >= MaxArgLen {
				warnings = append(warnings, fmt.Sprintf("exec_exemption %q target %q too long (>=%d), skipping", ex.ID, norm, MaxArgLen))
				continue
			}
			mode := ParseTargetMatchMode(t.MatchMode, norm)
			validTargets++
			for _, b := range bins {
				if len(exempts) >= MaxExecExemptions {
					warnings = append(warnings, fmt.Sprintf("reached max exec exemptions (%d), skipping %s/%s:%s", MaxExecExemptions, ex.ID, b.name, norm))
					return exempts, warnings
				}
				var item ExecExemption
				copy(item.CallerPath[:], caller)
				copy(item.Target[:], norm)
				copy(item.Binary[:], b.name)
				item.CallerLen = uint16(len(caller))
				item.TargetLen = uint16(len(norm))
				item.BinaryLen = uint8(len(b.name))
				item.BinaryMatch = b.mode
				item.TargetMode = mode
				exempts = append(exempts, item)
			}
		}
		if validTargets == 0 {
			warnings = append(warnings, fmt.Sprintf("exec_exemption %q has no valid targets, skipping", ex.ID))
		}
	}

	return exempts, warnings
}
