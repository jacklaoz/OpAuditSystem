package sensor

import (
	"path"
	"path/filepath"
	"strings"
	"sync/atomic"

	"op-audit/internal/rules"
)

type compiledRuleSet struct {
	cmdRules         []rules.CmdRule
	targetRules      []rules.TargetRule
	execExemptions   []rules.ExecExemption
	vfsRules         []rules.VFSRule
	exemptSet        map[string]struct{}
	recordingEnabled bool
	lsmScope         string
}

// RuleMatcher 线程安全的用户态规则引擎，直接复用 rules.yaml 编译产物：
//   - FreeBSD L2 (/dev/auditpipe OpenBSM) 匹配 execve 与 VFS 敏感文件操作
//   - BSD L1 (ForceCommand PTY 包装器) 同步匹配交互式/非交互式高危命令
type RuleMatcher struct {
	state atomic.Pointer[compiledRuleSet]
}

func NewRuleMatcher(cfg *rules.RuleConfig) *RuleMatcher {
	m := &RuleMatcher{}
	if cfg != nil {
		m.Update(cfg)
	}
	return m
}

func (m *RuleMatcher) Update(cfg *rules.RuleConfig) {
	if m == nil || cfg == nil {
		return
	}
	cmdRules, targetRules, _ := rules.CompileRules(cfg)
	execExemptions, _ := rules.CompileExecExemptions(cfg)
	vfsRules, exemptList, _ := rules.CompileVFSRules(cfg)

	exempt := make(map[string]struct{}, len(exemptList))
	for _, ex := range exemptList {
		name := cBytesString(ex.Comm[:])
		if name != "" {
			exempt[name] = struct{}{}
		}
	}

	rs := &compiledRuleSet{
		cmdRules:         cmdRules,
		targetRules:      targetRules,
		execExemptions:   execExemptions,
		vfsRules:         vfsRules,
		exemptSet:        exempt,
		recordingEnabled: rules.BoolOrDefault(cfg.Recording.Enabled, true),
		lsmScope:         rules.LSMScopeString(rules.ParseLSMScope(cfg.LSM.Scope)),
	}
	m.state.Store(rs)
}

func (m *RuleMatcher) RecordingEnabled() bool {
	if m == nil {
		return true
	}
	rs := m.state.Load()
	if rs == nil {
		return true
	}
	return rs.recordingEnabled
}

func (m *RuleMatcher) LSMScope() string {
	if m == nil {
		return "login_or_tty"
	}
	rs := m.state.Load()
	if rs == nil || rs.lsmScope == "" {
		return "login_or_tty"
	}
	return rs.lsmScope
}

func cBytesString(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}

func matchBinary(binName string, rule rules.CmdRule) bool {
	pat := cBytesString(rule.Binary[:])
	if pat == "" {
		return false
	}
	if rule.BinaryMatch == rules.BinMatchPrefix {
		return strings.HasPrefix(binName, pat)
	}
	return binName == pat
}

func normalizeTargetPath(raw, cwd string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if strings.HasPrefix(raw, "/") {
		return path.Clean(raw)
	}
	if cwd != "" && strings.HasPrefix(cwd, "/") {
		return path.Clean(cwd + "/" + raw)
	}
	return path.Clean(raw)
}

func matchTargetRule(rawArg, cwd string, tr rules.TargetRule) bool {
	pat := cBytesString(tr.Path[:])
	if pat == "" {
		return false
	}
	switch tr.MatchMode {
	case rules.TargetMatchRawPrefix:
		cleaned := rawArg
		for strings.Contains(cleaned, "//") {
			cleaned = strings.ReplaceAll(cleaned, "//", "/")
		}
		return strings.HasPrefix(cleaned, pat)
	case rules.TargetMatchExact:
		return normalizeTargetPath(rawArg, cwd) == pat
	case rules.TargetMatchPathPrefix:
		norm := normalizeTargetPath(rawArg, cwd)
		if pat == "/" {
			return norm == "/" || strings.HasPrefix(norm, "/")
		}
		if norm == pat {
			return true
		}
		if strings.HasSuffix(pat, "/") {
			return strings.HasPrefix(norm, pat)
		}
		return strings.HasPrefix(norm, pat+"/")
	default:
		return normalizeTargetPath(rawArg, cwd) == pat
	}
}

func matchExecExemption(callerExe, binName, rawArg, cwd string, ex rules.ExecExemption) bool {
	if callerExe == "" || ex.CallerLen == 0 || ex.BinaryLen == 0 || ex.TargetLen == 0 {
		return false
	}
	callerPat := cBytesString(ex.CallerPath[:])
	if path.Clean(callerExe) != callerPat {
		return false
	}
	binPat := cBytesString(ex.Binary[:])
	if ex.BinaryMatch == rules.BinMatchPrefix {
		if !strings.HasPrefix(binName, binPat) {
			return false
		}
	} else if binName != binPat {
		return false
	}
	targetPat := cBytesString(ex.Target[:])
	switch ex.TargetMode {
	case rules.TargetMatchRawPrefix:
		cleaned := rawArg
		for strings.Contains(cleaned, "//") {
			cleaned = strings.ReplaceAll(cleaned, "//", "/")
		}
		return strings.HasPrefix(cleaned, targetPat)
	case rules.TargetMatchExact:
		return normalizeTargetPath(rawArg, cwd) == targetPat
	case rules.TargetMatchPathPrefix:
		norm := normalizeTargetPath(rawArg, cwd)
		if targetPat == "/" {
			return norm == "/" || strings.HasPrefix(norm, "/")
		}
		return norm == targetPat || strings.HasPrefix(norm, targetPat+"/")
	default:
		return normalizeTargetPath(rawArg, cwd) == targetPat
	}
}

func isExecTargetExempted(rs *compiledRuleSet, callerExe, binName, rawArg, cwd string) bool {
	if callerExe == "" || len(rs.execExemptions) == 0 {
		return false
	}
	for _, ex := range rs.execExemptions {
		if matchExecExemption(callerExe, binName, rawArg, cwd, ex) {
			return true
		}
	}
	return false
}

// EvaluateExec 根据编译后的 rules.yaml 评估一次 execve(binPath, argv)
func (m *RuleMatcher) EvaluateExec(binPath string, argv []string, cwd, comm string, source uint8) (CmdPayload, bool) {
	return m.EvaluateExecWithCaller(binPath, argv, cwd, comm, "", source)
}

// EvaluateExecWithCaller 与 EvaluateExec 相同，并支持基于调用方可执行文件绝对路径的 exec_exemptions 豁免
func (m *RuleMatcher) EvaluateExecWithCaller(binPath string, argv []string, cwd, comm, callerExe string, source uint8) (CmdPayload, bool) {
	if m == nil {
		return CmdPayload{}, false
	}
	rs := m.state.Load()
	if rs == nil {
		return CmdPayload{}, false
	}
	if comm != "" {
		if _, ok := rs.exemptSet[comm]; ok {
			return CmdPayload{}, false
		}
	}

	binBase := filepath.Base(strings.TrimSpace(binPath))
	if binBase == "" || binBase == "." || binBase == "/" {
		if len(argv) > 0 {
			binBase = filepath.Base(strings.TrimSpace(argv[0]))
		}
	}
	if binBase == "" {
		return CmdPayload{}, false
	}
	if _, ok := rs.exemptSet[binBase]; ok {
		return CmdPayload{}, false
	}

	var args []string
	if len(argv) > 1 {
		args = argv[1:]
	}

	// 解析常见 CLI 标志位与 dd of= 目标
	hasRecursive := false
	hasForce := false
	hasFlush := false
	ddOfTarget := ""
	var positional []string

	for _, a := range args {
		if strings.HasPrefix(a, "of=") && len(a) > 3 {
			ddOfTarget = strings.TrimPrefix(a, "of=")
			positional = append(positional, ddOfTarget)
			continue
		}
		if strings.HasPrefix(a, "--") {
			switch a {
			case "--recursive":
				hasRecursive = true
			case "--force":
				hasForce = true
			case "--flush":
				hasFlush = true
			}
			continue
		}
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			flags := a[1:]
			if strings.ContainsAny(flags, "rR") {
				hasRecursive = true
			}
			if strings.ContainsRune(flags, 'f') {
				hasForce = true
			}
			if strings.ContainsRune(flags, 'F') {
				hasFlush = true
			}
			continue
		}
		positional = append(positional, a)
	}

	var best CmdPayload
	matched := false

	for _, cr := range rs.cmdRules {
		if !matchBinary(binBase, cr) {
			continue
		}
		if (cr.Flags&rules.RuleFlagRequireRecursive) != 0 && !hasRecursive {
			continue
		}
		if (cr.Flags&rules.RuleFlagRequireForce) != 0 && !hasForce {
			continue
		}
		if (cr.Flags&rules.RuleFlagRequireFlush) != 0 && !hasFlush {
			continue
		}

		hitTarget := ""
		if cr.TargetCount == 0 {
			if len(args) > 0 {
				hitTarget = strings.Join(args, " ")
				if len(hitTarget) > 120 {
					hitTarget = hitTarget[:120]
				}
			}
		} else {
			start := int(cr.TargetStart)
			end := start + int(cr.TargetCount)
			if end > len(rs.targetRules) {
				end = len(rs.targetRules)
			}
			candidates := positional
			if (cr.Flags & rules.RuleFlagMatchDDOf) != 0 {
				if ddOfTarget == "" {
					continue
				}
				candidates = []string{ddOfTarget}
			}
			foundTarget := false
			for _, cand := range candidates {
				for _, tr := range rs.targetRules[start:end] {
					if matchTargetRule(cand, cwd, tr) {
						if isExecTargetExempted(rs, callerExe, binBase, cand, cwd) {
							break
						}
						hitTarget = cand
						foundTarget = true
						break
					}
				}
				if foundTarget {
					break
				}
			}
			if !foundTarget {
				continue
			}
		}

		cand := CmdPayload{
			RuleID:   cBytesString(cr.RuleID[:]),
			Binary:   binBase,
			Target:   hitTarget,
			Action:   cr.Action,
			Severity: cr.Severity,
			Source:   source,
		}
		// BLOCK (ActionKill) 优先于 ALERT；同动作高危优先
		if !matched ||
			(cand.Action == rules.ActionKill && best.Action != rules.ActionKill) ||
			(cand.Action == best.Action && cand.Severity > best.Severity) {
			best = cand
			matched = true
		}
	}
	return best, matched
}

// EvaluateVFS 根据编译后的 vfs_rules 评估文件敏感写入/删除/重命名操作（供 FreeBSD OpenBSM 使用）
func (m *RuleMatcher) EvaluateVFS(opMask uint8, filePath, comm string, source uint8) (CmdPayload, bool) {
	if m == nil || opMask == 0 || strings.TrimSpace(filePath) == "" {
		return CmdPayload{}, false
	}
	rs := m.state.Load()
	if rs == nil {
		return CmdPayload{}, false
	}
	if comm != "" {
		if _, ok := rs.exemptSet[comm]; ok {
			return CmdPayload{}, false
		}
	}

	norm := path.Clean(strings.TrimSpace(filePath))
	var best CmdPayload
	matched := false

	for _, vr := range rs.vfsRules {
		if (vr.OpsMask & opMask) == 0 {
			continue
		}
		pat := cBytesString(vr.Path[:])
		if pat == "" {
			continue
		}
		hit := false
		switch vr.MatchMode {
		case rules.TargetMatchExact:
			hit = norm == pat
		case rules.TargetMatchPathPrefix:
			if pat == "/" {
				hit = strings.HasPrefix(norm, "/")
			} else if strings.HasSuffix(pat, "/") {
				hit = strings.HasPrefix(norm, pat)
			} else {
				hit = norm == pat || strings.HasPrefix(norm, pat+"/")
			}
		case rules.TargetMatchRawPrefix:
			hit = strings.HasPrefix(filePath, pat)
		}
		if !hit {
			continue
		}
		cand := CmdPayload{
			RuleID:   cBytesString(vr.RuleID[:]),
			Binary:   comm,
			Target:   norm,
			Action:   vr.Action,
			Severity: vr.Severity,
			Source:   source,
		}
		if !matched ||
			(cand.Action == rules.ActionKill && best.Action != rules.ActionKill) ||
			(cand.Action == best.Action && cand.Severity > best.Severity) {
			best = cand
			matched = true
		}
	}
	return best, matched
}

// EvaluateCommandLine 拆分 Shell 命令行（含 ; / && / || / | 与 sudo / doas / env 前缀）并逐段匹配 rules.yaml
func (m *RuleMatcher) EvaluateCommandLine(cmdLine, cwd string, source uint8) (CmdPayload, bool) {
	segments := splitShellSegments(cmdLine)
	var best CmdPayload
	matched := false

	for _, seg := range segments {
		argv := tokenizeShellArgs(seg)
		argv = stripShellWrappers(argv)
		if len(argv) == 0 {
			continue
		}
		if cand, ok := m.EvaluateExec(argv[0], argv, cwd, "", source); ok {
			if !matched ||
				(cand.Action == rules.ActionKill && best.Action != rules.ActionKill) ||
				(cand.Action == best.Action && cand.Severity > best.Severity) {
				best = cand
				matched = true
			}
		}
	}
	return best, matched
}

func splitShellSegments(line string) []string {
	var segs []string
	var cur strings.Builder
	inSingle, inDouble, escaped := false, false, false

	flush := func() {
		if s := strings.TrimSpace(cur.String()); s != "" {
			segs = append(segs, s)
		}
		cur.Reset()
	}

	for i := 0; i < len(line); i++ {
		ch := line[i]
		if escaped {
			cur.WriteByte(ch)
			escaped = false
			continue
		}
		if ch == '\\' && !inSingle {
			escaped = true
			cur.WriteByte(ch)
			continue
		}
		if ch == '\'' && !inDouble {
			inSingle = !inSingle
			cur.WriteByte(ch)
			continue
		}
		if ch == '"' && !inSingle {
			inDouble = !inDouble
			cur.WriteByte(ch)
			continue
		}
		if !inSingle && !inDouble {
			if ch == ';' || ch == '\n' {
				flush()
				continue
			}
			if ch == '|' || ch == '&' {
				flush()
				if i+1 < len(line) && line[i+1] == ch {
					i++
				}
				continue
			}
		}
		cur.WriteByte(ch)
	}
	flush()
	return segs
}

func tokenizeShellArgs(seg string) []string {
	var args []string
	var cur strings.Builder
	inSingle, inDouble, escaped := false, false, false
	hasToken := false

	flush := func() {
		if hasToken {
			args = append(args, cur.String())
			cur.Reset()
			hasToken = false
		}
	}

	for i := 0; i < len(seg); i++ {
		ch := seg[i]
		if escaped {
			cur.WriteByte(ch)
			hasToken = true
			escaped = false
			continue
		}
		if ch == '\\' && !inSingle {
			escaped = true
			continue
		}
		if ch == '\'' && !inDouble {
			inSingle = !inSingle
			hasToken = true
			continue
		}
		if ch == '"' && !inSingle {
			inDouble = !inDouble
			hasToken = true
			continue
		}
		if !inSingle && !inDouble && (ch == ' ' || ch == '\t') {
			flush()
			continue
		}
		cur.WriteByte(ch)
		hasToken = true
	}
	flush()
	return args
}

// stripShellWrappers 剥离环境变量赋值及 sudo / doas / env / command / nice / timeout 等包装前缀
func stripShellWrappers(argv []string) []string {
	for len(argv) > 0 {
		first := argv[0]
		// KEY=VAL 环境变量赋值前缀
		if strings.Contains(first, "=") && !strings.HasPrefix(first, "-") && !strings.HasPrefix(first, "/") {
			argv = argv[1:]
			continue
		}
		base := filepath.Base(first)
		switch base {
		case "sudo", "doas":
			argv = argv[1:]
			// 跳过 -u root 等选项
			for len(argv) > 0 && strings.HasPrefix(argv[0], "-") {
				opt := argv[0]
				argv = argv[1:]
				if (opt == "-u" || opt == "-g" || opt == "-p" || opt == "-C") && len(argv) > 0 {
					argv = argv[1:]
				}
			}
			continue
		case "env", "command", "nohup", "nice":
			argv = argv[1:]
			for len(argv) > 0 && strings.HasPrefix(argv[0], "-") {
				argv = argv[1:]
			}
			continue
		}
		break
	}
	return argv
}
