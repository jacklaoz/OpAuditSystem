package sshbastion

import (
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"unicode"

	"op-audit/internal/rules"
	"op-audit/internal/store"
)

type CommandVerdict struct {
	RiskLevel   string
	MatchedRule string
	Action      string
	Reason      string
}

type ParsedCommand struct {
	Command  string
	Redacted bool
}

var (
	ansiStripRe = regexp.MustCompile(`\x1b\[[0-9;?]*[a-zA-Z]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[()][0-9A-Za-z]`)
	pwdPromptRe = regexp.MustCompile(`(?i)(password|passphrase|enter pin|verification code|密码|口令)\s*(for\s+[^:：]+)?[:：]\s*$`)
	redirHighRe = regexp.MustCompile(`(?:^|\s)(?:[0-9]*)>>?\s*(/etc/(?:shadow|passwd|sudoers|fstab)|/dev/(?:sd|vd|nvme|xvd|hd|md)[a-z0-9]*|/dev/mapper/\S+)`)
)

// LineAuditParser 面向交互式 SSH 终端的命令重建与风险评估引擎：
//   - 识别 ANSI 转义序列、退格、Ctrl+U/Ctrl+W/Ctrl+C
//   - 识别密码提示符并自动脱敏，避免明文密码写入审计表
//   - 识别全屏应用（vim/top/htop/less）的 alternate screen，避免编辑按键污染命令流水
type LineAuditParser struct {
	mu           sync.Mutex
	line         []rune
	escState     int // 0=normal, 1=seen ESC, 2=CSI, 3=SS3
	inAltScreen  bool
	expectSecret bool
	stdoutTail   string
}

func NewLineAuditParser() *LineAuditParser {
	return &LineAuditParser{}
}

// ObserveStdout 监听远端输出，检测全屏应用切换与密码提示符
func (p *LineAuditParser) ObserveStdout(raw []byte) {
	if len(raw) == 0 {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()

	s := string(raw)
	if strings.Contains(s, "\x1b[?1049h") || strings.Contains(s, "\x1b[?47h") || strings.Contains(s, "\x1b[?1047h") {
		p.inAltScreen = true
		p.line = p.line[:0]
	}
	if strings.Contains(s, "\x1b[?1049l") || strings.Contains(s, "\x1b[?47l") || strings.Contains(s, "\x1b[?1047l") {
		p.inAltScreen = false
		p.line = p.line[:0]
	}

	cleaned := ansiStripRe.ReplaceAllString(s, "")
	if cleaned == "" {
		return
	}
	combined := p.stdoutTail + cleaned
	if len(combined) > 256 {
		combined = combined[len(combined)-256:]
	}
	p.stdoutTail = combined

	// 取最后一行判断是否为密码提示
	lastLine := combined
	if idx := strings.LastIndexAny(lastLine, "\r\n"); idx >= 0 {
		lastLine = lastLine[idx+1:]
	}
	trimmed := strings.TrimSpace(lastLine)
	if pwdPromptRe.MatchString(trimmed) {
		p.expectSecret = true
	} else if strings.HasSuffix(trimmed, "$") || strings.HasSuffix(trimmed, "#") || strings.HasSuffix(trimmed, ">") {
		p.expectSecret = false
	}
}

// PeekPendingCommand 返回当前尚未回车的输入缓冲（用于按回车前判定是否需要拦截）
func (p *LineAuditParser) PeekPendingCommand() (cmd string, secret bool, altScreen bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return strings.TrimSpace(string(p.line)), p.expectSecret, p.inAltScreen
}

// ResetLine 清空当前待提交行（用于高危命令被阻断后同步清空缓冲）
func (p *LineAuditParser) ResetLine() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.line = p.line[:0]
	p.escState = 0
}

// FeedInput 消费前端发来的原始按键序列，返回已按回车提交的命令列表
func (p *LineAuditParser) FeedInput(data string) []ParsedCommand {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.inAltScreen {
		return nil
	}

	var out []ParsedCommand
	for _, r := range data {
		// 处理 ANSI 转义序列
		if p.escState == 1 {
			if r == '[' {
				p.escState = 2
			} else if r == 'O' {
				p.escState = 3
			} else {
				p.escState = 0
			}
			continue
		}
		if p.escState == 2 {
			// CSI 终止字节范围为 0x40..0x7E
			if r >= 0x40 && r <= 0x7E {
				p.escState = 0
			}
			continue
		}
		if p.escState == 3 {
			p.escState = 0
			continue
		}

		switch r {
		case 0x1b: // ESC
			p.escState = 1
		case '\r', '\n':
			cmd := strings.TrimSpace(string(p.line))
			p.line = p.line[:0]
			wasSecret := p.expectSecret
			p.expectSecret = false
			if cmd != "" {
				if wasSecret {
					out = append(out, ParsedCommand{Command: "[PASSWORD REDACTED]", Redacted: true})
				} else {
					if len(cmd) > 1000 {
						cmd = cmd[:1000]
					}
					out = append(out, ParsedCommand{Command: cmd})
				}
			}
		case 0x7f, 0x08: // Backspace / DEL
			if len(p.line) > 0 {
				p.line = p.line[:len(p.line)-1]
			}
		case 0x03, 0x15: // Ctrl+C / Ctrl+U
			p.line = p.line[:0]
			p.expectSecret = false
		case 0x17: // Ctrl+W (delete previous word)
			for len(p.line) > 0 && unicode.IsSpace(p.line[len(p.line)-1]) {
				p.line = p.line[:len(p.line)-1]
			}
			for len(p.line) > 0 && !unicode.IsSpace(p.line[len(p.line)-1]) {
				p.line = p.line[:len(p.line)-1]
			}
		case '\t':
			p.line = append(p.line, ' ')
		default:
			if r >= 0x20 && len(p.line) < 1024 {
				p.line = append(p.line, r)
			}
		}
	}
	return out
}

// EvaluateCommand 对单行 Shell 命令进行多段拆解并与当前 rules.yaml 命令规则联动评估
func EvaluateCommand(cmdLine string, blockEnabled bool, cfg *rules.RuleConfig) CommandVerdict {
	verdict := CommandVerdict{
		RiskLevel: store.SSHRiskNormal,
		Action:    store.SSHCmdActionAllow,
	}
	trimmed := strings.TrimSpace(cmdLine)
	if trimmed == "" || trimmed == "[PASSWORD REDACTED]" || strings.HasPrefix(trimmed, "#") {
		return verdict
	}

	// 1. 先检查高危重定向覆写（如 > /etc/shadow, > /dev/sda）
	if m := redirHighRe.FindStringSubmatch(trimmed); len(m) >= 2 {
		act := store.SSHCmdActionAlert
		if blockEnabled {
			act = store.SSHCmdActionBlock
		}
		return CommandVerdict{
			RiskLevel:   store.SSHRiskCritical,
			MatchedRule: "SSH-REDIR-001",
			Action:      act,
			Reason:      "禁止通过 Shell 重定向覆写核心文件或块设备: " + m[1],
		}
	}

	// 2. 拆解复合命令段（; / && / || / |），逐段按 rules.yaml command_rules 评估
	segments := splitShellSegments(trimmed)
	bestRank := 0

	for _, seg := range segments {
		tokens := splitShellTokens(seg)
		tokens = stripCommandWrappers(tokens)
		if len(tokens) == 0 {
			continue
		}
		binBase := filepath.Base(tokens[0])
		args := tokens[1:]

		if cfg != nil {
			for _, cr := range cfg.CommandRules {
				if !cr.Enabled {
					continue
				}
				if !matchRuleBinary(binBase, cr) {
					continue
				}
				matchedTarget, ok := matchRuleArgs(args, cr)
				if !ok {
					continue
				}
				sev := strings.ToUpper(strings.TrimSpace(cr.Severity))
				if sev == "" {
					sev = store.SSHRiskHigh
				}
				action := rules.ParseAction(cr.Action)
				sshAct := store.SSHCmdActionAlert
				if action == rules.ActionKill && blockEnabled {
					sshAct = store.SSHCmdActionBlock
				}
				rank := riskRank(sev, sshAct)
				if rank > bestRank {
					bestRank = rank
					reason := cr.Name
					if reason == "" {
						reason = "命中高危命令策略 " + cr.ID
					}
					if matchedTarget != "" {
						reason += " (" + matchedTarget + ")"
					}
					verdict = CommandVerdict{
						RiskLevel:   sev,
						MatchedRule: cr.ID,
						Action:      sshAct,
						Reason:      reason,
					}
				}
			}
		}
	}

	return verdict
}

func riskRank(sev, act string) int {
	base := 0
	switch sev {
	case store.SSHRiskCritical:
		base = 40
	case store.SSHRiskHigh:
		base = 30
	case store.SSHRiskMedium:
		base = 20
	default:
		base = 10
	}
	if act == store.SSHCmdActionBlock {
		base += 100
	}
	return base
}

func splitShellSegments(s string) []string {
	var segs []string
	var cur strings.Builder
	var quote rune
	escaped := false

	runes := []rune(s)
	for i := 0; i < len(runes); i++ {
		r := runes[i]
		if escaped {
			cur.WriteRune(r)
			escaped = false
			continue
		}
		if r == '\\' && quote != '\'' {
			escaped = true
			cur.WriteRune(r)
			continue
		}
		if quote != 0 {
			if r == quote {
				quote = 0
			}
			cur.WriteRune(r)
			continue
		}
		if r == '\'' || r == '"' {
			quote = r
			cur.WriteRune(r)
			continue
		}
		if r == ';' {
			segs = append(segs, cur.String())
			cur.Reset()
			continue
		}
		if (r == '&' || r == '|') && i+1 < len(runes) && runes[i+1] == r {
			segs = append(segs, cur.String())
			cur.Reset()
			i++
			continue
		}
		if r == '|' {
			segs = append(segs, cur.String())
			cur.Reset()
			continue
		}
		cur.WriteRune(r)
	}
	if cur.Len() > 0 {
		segs = append(segs, cur.String())
	}
	return segs
}

func splitShellTokens(seg string) []string {
	var toks []string
	var cur strings.Builder
	var quote rune
	escaped := false

	for _, r := range seg {
		if escaped {
			cur.WriteRune(r)
			escaped = false
			continue
		}
		if r == '\\' && quote != '\'' {
			escaped = true
			continue
		}
		if quote != 0 {
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
			continue
		}
		if r == '\'' || r == '"' {
			quote = r
			continue
		}
		if unicode.IsSpace(r) {
			if cur.Len() > 0 {
				toks = append(toks, cur.String())
				cur.Reset()
			}
			continue
		}
		cur.WriteRune(r)
	}
	if cur.Len() > 0 {
		toks = append(toks, cur.String())
	}
	return toks
}

func stripCommandWrappers(tokens []string) []string {
	for len(tokens) > 0 {
		head := filepath.Base(tokens[0])
		if strings.Contains(tokens[0], "=") && !strings.HasPrefix(tokens[0], "-") {
			// ENV=val cmd ...
			tokens = tokens[1:]
			continue
		}
		if head == "sudo" || head == "nohup" || head == "time" || head == "command" || head == "env" {
			tokens = tokens[1:]
			// 跳过 sudo 常见参数（如 -u root, -i, -E）
			for len(tokens) > 0 && strings.HasPrefix(tokens[0], "-") {
				flag := tokens[0]
				tokens = tokens[1:]
				if (flag == "-u" || flag == "-g" || flag == "-C") && len(tokens) > 0 {
					tokens = tokens[1:]
				}
			}
			continue
		}
		break
	}
	return tokens
}

func matchRuleBinary(binBase string, cr rules.CommandRuleConfig) bool {
	var candidates []string
	if strings.TrimSpace(cr.Binary) != "" {
		candidates = append(candidates, cr.Binary)
	}
	candidates = append(candidates, cr.Binaries...)
	for _, raw := range candidates {
		name, mode := rules.ParseBinaryPattern(raw, cr.BinaryMatch)
		if name == "" {
			continue
		}
		if mode == rules.BinMatchPrefix {
			if strings.HasPrefix(binBase, name) {
				return true
			}
		} else if binBase == name {
			return true
		}
	}
	return false
}

func matchRuleArgs(args []string, cr rules.CommandRuleConfig) (string, bool) {
	hasRec := false
	hasForce := false
	hasFlush := false
	endOpts := false

	var positional []string
	var ddOfTargets []string

	for _, a := range args {
		if a == "" {
			continue
		}
		if cr.MatchDDOf && strings.HasPrefix(a, "of=") {
			ddOfTargets = append(ddOfTargets, strings.TrimPrefix(a, "of="))
			continue
		}
		if !endOpts && a == "--" {
			endOpts = true
			continue
		}
		if !endOpts && strings.HasPrefix(a, "--") {
			switch a {
			case "--recursive":
				hasRec = true
			case "--force":
				hasForce = true
			case "--flush":
				hasFlush = true
			}
			continue
		}
		if !endOpts && strings.HasPrefix(a, "-") && len(a) > 1 {
			for _, ch := range a[1:] {
				switch ch {
				case 'r', 'R':
					hasRec = true
				case 'f':
					hasForce = true
				case 'F':
					hasFlush = true
				}
			}
			continue
		}
		if strings.EqualFold(a, "flush") {
			hasFlush = true
		}
		positional = append(positional, a)
	}

	if cr.RequireRecursiveFlag && !hasRec {
		return "", false
	}
	if cr.RequireForceFlag && !hasForce {
		return "", false
	}
	if cr.RequireFlushFlag && !hasFlush {
		return "", false
	}
	if len(cr.Targets) == 0 {
		return "", true
	}

	checkTargets := positional
	if cr.MatchDDOf {
		checkTargets = ddOfTargets
	}

	for _, cand := range checkTargets {
		cleanCand := path.Clean(cand)
		for _, t := range cr.Targets {
			mode := rules.ParseTargetMatchMode(t.MatchMode, strings.TrimSpace(t.Path))
			rulePath := rules.NormalizeRulePath(t.Path, mode)
			if rulePath == "" {
				continue
			}
			switch mode {
			case rules.TargetMatchExact:
				if cleanCand == rulePath || (rulePath == "/" && (cand == "/*" || cleanCand == "/*")) || cand == rulePath+"/*" {
					return cand, true
				}
			case rules.TargetMatchPathPrefix:
				if cleanCand == rulePath || strings.HasPrefix(cleanCand, rulePath+"/") {
					return cand, true
				}
			case rules.TargetMatchRawPrefix:
				if strings.HasPrefix(cleanCand, rulePath) || strings.HasPrefix(cand, rulePath) {
					return cand, true
				}
			}
		}
	}

	return "", false
}
