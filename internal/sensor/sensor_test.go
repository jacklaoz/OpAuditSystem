package sensor

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"op-audit/internal/rules"
)

const testRulesYAML = `
version: "3.0"
recording:
  enabled: true
lsm:
  mode: auto
  vfs_protection: true
  scope: login_or_tty
  exempt_comms:
    - trusted_backup
command_rules:
  - id: CMD_RM_ETC
    name: Block rm -rf /etc
    enabled: true
    binary: rm
    require_recursive_flag: true
    action: kill
    severity: critical
    targets:
      - path: /etc
        match_mode: path_prefix
  - id: CMD_RM_VAR
    name: Block rm -rf /var
    enabled: true
    binary: rm
    require_recursive_flag: true
    action: kill
    severity: high
    targets:
      - path: /var
        match_mode: path_prefix
  - id: CMD_DD_DISK
    name: Block dd overwrite disk
    enabled: true
    binary: dd
    match_dd_of: true
    action: kill
    severity: critical
    targets:
      - path: /dev/sd
        match_mode: raw_prefix
  - id: CMD_CHMOD_ALERT
    name: Alert chmod
    enabled: true
    binary: chmod
    action: alert
    severity: medium
exec_exemptions:
  - id: EXEMPT_DPKG_TMP_CI
    name: Allow dpkg cleanup tmp.ci
    enabled: true
    caller_path: /usr/bin/dpkg
    binary: rm
    targets:
      - path: /var/lib/dpkg/tmp.ci
        match_mode: exact
vfs_rules:
  - id: VFS_SHADOW_PROTECT
    name: Protect shadow & master.passwd
    enabled: true
    ops: [write, unlink, rename]
    action: kill
    severity: critical
    targets:
      - path: /etc/shadow
        match_mode: exact
      - path: /etc/master.passwd
        match_mode: exact
`

func loadTestMatcher(t *testing.T) *RuleMatcher {
	t.Helper()
	cfg, err := rules.ParseConfigYAML([]byte(testRulesYAML))
	if err != nil {
		t.Fatalf("ParseConfigYAML: %v", err)
	}
	return NewRuleMatcher(cfg)
}

func TestRuleMatcherExecVFSAndCommandLine(t *testing.T) {
	m := loadTestMatcher(t)

	// 1. 精确命中 rm -rf /etc/passwd（带路径规范化与 sudo/doas 包装剥离）
	hit, ok := m.EvaluateCommandLine(`echo ok && doas -u root /bin/rm -rf /var/../etc/passwd`, "/", SourceBSDPTYWrapper)
	if !ok || hit.RuleID != "CMD_RM_ETC" || hit.Action != rules.ActionKill {
		t.Fatalf("expected CMD_RM_ETC kill hit, got ok=%v hit=%+v", ok, hit)
	}

	// 2. 缺少 -r 标志不应误拦
	if _, ok := m.EvaluateCommandLine(`rm /etc/passwd`, "/", SourceBSDPTYWrapper); ok {
		t.Fatalf("rm without -r should not match require_recursive_flag rule")
	}

	// 3. dd of=/dev/sda 命中 raw_prefix
	hit, ok = m.EvaluateCommandLine(`sudo dd if=/dev/zero of=/dev/sda bs=1M`, "/", SourceBSDPTYWrapper)
	if !ok || hit.RuleID != "CMD_DD_DISK" || hit.Action != rules.ActionKill {
		t.Fatalf("expected CMD_DD_DISK hit, got ok=%v hit=%+v", ok, hit)
	}

	// 4. VFS 敏感文件删除命中 FreeBSD /etc/master.passwd
	vfsHit, ok := m.EvaluateVFS(rules.VFSOpUnlink, "/etc/master.passwd", "vim", SourceBSDAuditPipe)
	if !ok || vfsHit.RuleID != "VFS_SHADOW_PROTECT" || vfsHit.Action != rules.ActionKill {
		t.Fatalf("expected VFS_SHADOW_PROTECT hit, got ok=%v hit=%+v", ok, vfsHit)
	}

	// 5. 白名单进程 exempt_comms 必须放行
	if _, ok := m.EvaluateVFS(rules.VFSOpWrite, "/etc/master.passwd", "trusted_backup", SourceBSDAuditPipe); ok {
		t.Fatalf("exempt_comm trusted_backup should be skipped")
	}

	// 6. 命令级受控豁免：仅 /usr/bin/dpkg 对 /var/lib/dpkg/tmp.ci 执行 rm 时放行
	if hit, ok := m.EvaluateExecWithCaller("/usr/bin/rm", []string{"rm", "-rf", "/var/lib/dpkg/tmp.ci"}, "/", "dpkg", "/usr/bin/dpkg", SourceLSMExec); ok {
		t.Fatalf("expected dpkg cleanup of /var/lib/dpkg/tmp.ci to be exempted, got hit=%+v", hit)
	}
	if hit, ok := m.EvaluateExecWithCaller("/usr/bin/rm", []string{"rm", "-rf", "tmp.ci"}, "/var/lib/dpkg", "dpkg", "/usr/bin/dpkg", SourceLSMExec); ok {
		t.Fatalf("expected relative dpkg cleanup of tmp.ci to be exempted, got hit=%+v", hit)
	}
	// 非 /usr/bin/dpkg 调用（含同名伪造路径）必须拦截
	if hit, ok := m.EvaluateExecWithCaller("/usr/bin/rm", []string{"rm", "-rf", "/var/lib/dpkg/tmp.ci"}, "/", "dpkg", "/tmp/dpkg", SourceLSMExec); !ok || hit.RuleID != "CMD_RM_VAR" {
		t.Fatalf("expected spoofed /tmp/dpkg caller to be blocked, got ok=%v hit=%+v", ok, hit)
	}
	// 夹带其他受保护路径必须拦截
	if hit, ok := m.EvaluateExecWithCaller("/usr/bin/rm", []string{"rm", "-rf", "/var/lib/dpkg/tmp.ci", "/var/log"}, "/", "dpkg", "/usr/bin/dpkg", SourceLSMExec); !ok || hit.RuleID != "CMD_RM_VAR" || hit.Target != "/var/log" {
		t.Fatalf("expected piggybacked /var/log to be blocked, got ok=%v hit=%+v", ok, hit)
	}
	// exact 豁免不应放行子路径、通配符或路径穿越
	for _, badArg := range []string{"/var/lib/dpkg/tmp.ci/sub", "/var/lib/dpkg/tmp.ci/*", "/var/lib/dpkg/tmp.ci/../../etc"} {
		if hit, ok := m.EvaluateExecWithCaller("/usr/bin/rm", []string{"rm", "-rf", badArg}, "/", "dpkg", "/usr/bin/dpkg", SourceLSMExec); !ok || hit.Action != rules.ActionKill {
			t.Fatalf("expected %q to stay blocked, got ok=%v hit=%+v", badArg, ok, hit)
		}
	}
	// 缺少目标或非绝对 caller_path 的豁免配置应告警并跳过
	badCfg, err := rules.ParseConfigYAML([]byte(`
exec_exemptions:
  - id: BAD_REL
    enabled: true
    caller_path: dpkg
    binary: rm
    targets: [{ path: /var/lib/dpkg/tmp.ci, match_mode: exact }]
  - id: BAD_EMPTY
    enabled: true
    caller_path: /usr/bin/dpkg
    binary: rm
    targets: []
`))
	if err != nil {
		t.Fatalf("ParseConfigYAML badCfg: %v", err)
	}
	badCompiled, badWarnings := rules.CompileExecExemptions(badCfg)
	if len(badCompiled) != 0 || len(badWarnings) != 2 {
		t.Fatalf("expected 0 compiled and 2 warnings, got compiled=%d warnings=%v", len(badCompiled), badWarnings)
	}
}

// buildBSMRecordPacket 构造真实 FreeBSD 大端 OpenBSM 二进制审计帧，用于零 FreeBSD 宿主环境下的严格单测
func buildBSMRecordPacket(hdrTok byte, evType uint16, auid, pid uint32, paths []string, execArgs []string) []byte {
	var body bytes.Buffer
	// Subject32 token (auid, euid, egid, ruid, rgid, pid, sid, port, addr)
	body.WriteByte(bsmTokSubject32)
	_ = binary.Write(&body, binary.BigEndian, auid)
	_ = binary.Write(&body, binary.BigEndian, uint32(0))
	_ = binary.Write(&body, binary.BigEndian, uint32(0))
	_ = binary.Write(&body, binary.BigEndian, auid)
	_ = binary.Write(&body, binary.BigEndian, uint32(0))
	_ = binary.Write(&body, binary.BigEndian, pid)
	_ = binary.Write(&body, binary.BigEndian, uint32(99))
	_ = binary.Write(&body, binary.BigEndian, uint32(0))
	_ = binary.Write(&body, binary.BigEndian, uint32(0x7f000001))

	for _, p := range paths {
		raw := append([]byte(p), 0)
		body.WriteByte(bsmTokPath)
		_ = binary.Write(&body, binary.BigEndian, uint16(len(raw)))
		body.Write(raw)
	}

	if len(execArgs) > 0 {
		body.WriteByte(bsmTokExecArgs)
		_ = binary.Write(&body, binary.BigEndian, uint32(len(execArgs)))
		for _, a := range execArgs {
			body.WriteString(a)
			body.WriteByte(0)
		}
	}

	// Return32 token
	body.WriteByte(bsmTokReturn32)
	body.WriteByte(0)
	_ = binary.Write(&body, binary.BigEndian, uint32(0))

	// Trailer token
	hdrSize := 18
	if hdrTok == bsmTokHeader64 {
		hdrSize = 26
	}
	totalLen := uint32(hdrSize + body.Len() + 7)
	body.WriteByte(bsmTokTrailer)
	_ = binary.Write(&body, binary.BigEndian, uint16(0xb105))
	_ = binary.Write(&body, binary.BigEndian, totalLen)

	var pkt bytes.Buffer
	pkt.WriteByte(hdrTok)
	_ = binary.Write(&pkt, binary.BigEndian, totalLen)
	pkt.WriteByte(11) // OpenBSM version
	_ = binary.Write(&pkt, binary.BigEndian, evType)
	_ = binary.Write(&pkt, binary.BigEndian, uint16(0))
	now := time.Now()
	if hdrTok == bsmTokHeader64 {
		_ = binary.Write(&pkt, binary.BigEndian, uint64(now.Unix()))
		_ = binary.Write(&pkt, binary.BigEndian, uint64(now.Nanosecond()/1e6))
	} else {
		_ = binary.Write(&pkt, binary.BigEndian, uint32(now.Unix()))
		_ = binary.Write(&pkt, binary.BigEndian, uint32(now.Nanosecond()/1e6))
	}
	pkt.Write(body.Bytes())
	return pkt.Bytes()
}

func TestOpenBSMParserExecAndVFSRecords(t *testing.T) {
	m := loadTestMatcher(t)

	// 流中包含：前导垃圾字节(验证帧头重同步) + 64位 AUE_EXECVE + 32位 AUE_UNLINK
	var stream bytes.Buffer
	stream.Write([]byte{0x00, 0xff, 0xaa})
	stream.Write(buildBSMRecordPacket(
		bsmTokHeader64, AUEExecve, 1001, 4567,
		[]string{"/bin/rm"},
		[]string{"rm", "-rf", "/etc/ssh"},
	))
	stream.Write(buildBSMRecordPacket(
		bsmTokHeader32, AUEUnlink, 1002, 7890,
		[]string{"/etc/master.passwd"},
		nil,
	))

	br := bufio.NewReader(&stream)

	// 1. 解析并匹配 AUE_EXECVE
	rec1, err := ReadNextBSMRecord(br)
	if err != nil {
		t.Fatalf("ReadNextBSMRecord 1: %v", err)
	}
	if rec1.EventType != AUEExecve || rec1.AuditUID != 1001 || rec1.PID != 4567 {
		t.Fatalf("unexpected BSM rec1: %+v", rec1)
	}
	ev1, ok := EvaluateBSMRecord(rec1, m)
	if !ok || ev1.Type != EventCmdBlock || ev1.Cmd == nil || ev1.Cmd.RuleID != "CMD_RM_ETC" || ev1.Cmd.Source != SourceBSDAuditPipe {
		t.Fatalf("expected EventCmdBlock CMD_RM_ETC from OpenBSM, got ok=%v ev=%+v", ok, ev1)
	}

	// 2. 解析并匹配 AUE_UNLINK VFS 规则
	rec2, err := ReadNextBSMRecord(br)
	if err != nil {
		t.Fatalf("ReadNextBSMRecord 2: %v", err)
	}
	ev2, ok := EvaluateBSMRecord(rec2, m)
	if !ok || ev2.Type != EventVFSBlock || ev2.Cmd == nil || ev2.Cmd.RuleID != "VFS_SHADOW_PROTECT" || ev2.LoginUID != 1002 {
		t.Fatalf("expected EventVFSBlock VFS_SHADOW_PROTECT from OpenBSM, got ok=%v ev=%+v", ok, ev2)
	}
}

func TestPTYBridgeAndNonInteractiveForceCommandBlocking(t *testing.T) {
	tmp := t.TempDir()
	rulesPath := filepath.Join(tmp, "rules.yaml")
	if err := os.WriteFile(rulesPath, []byte(testRulesYAML), 0640); err != nil {
		t.Fatalf("write rules: %v", err)
	}
	sockPath := filepath.Join(tmp, "pty.sock")
	recDir := filepath.Join(tmp, "records")

	var (
		mu     sync.Mutex
		events []*Event
	)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	srv, err := StartPTYBridgeServer(ctx, sockPath, func(ev *Event) {
		mu.Lock()
		events = append(events, ev)
		mu.Unlock()
	})
	if err != nil {
		t.Fatalf("StartPTYBridgeServer: %v", err)
	}
	defer srv.Close()

	// 1. 危险命令必须被同步拦截（返回码 126），且目标文件绝不能被创建/触碰
	canaryFile := filepath.Join(tmp, "must_not_run")
	code := RunPTYWrapper(PTYWrapperOptions{
		RulesPath:   rulesPath,
		RecordsDir:  recDir,
		SocketPath:  sockPath,
		OrigCommand: "rm -rf /etc/passwd; touch " + canaryFile,
		Shell:       "/bin/sh",
	})
	if code != 126 {
		t.Fatalf("expected exit code 126 for blocked command, got %d", code)
	}
	if _, err := os.Stat(canaryFile); err == nil {
		t.Fatalf("blocked command still executed side effect!")
	}

	// 2. 合法命令放行并返回 0，同时流式上报屏幕输出
	code = RunPTYWrapper(PTYWrapperOptions{
		RulesPath:   rulesPath,
		RecordsDir:  recDir,
		SocketPath:  sockPath,
		OrigCommand: "echo BSD_L1_WRAPPER_OK",
		Shell:       "/bin/sh",
	})
	if code != 0 {
		t.Fatalf("expected exit code 0 for safe command, got %d", code)
	}

	time.Sleep(80 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	foundBlock := false
	foundOutput := false
	for _, ev := range events {
		if ev.Type == EventCmdBlock && ev.Cmd != nil && ev.Cmd.RuleID == "CMD_RM_ETC" {
			foundBlock = true
		}
		if ev.Type == EventOutput && strings.Contains(string(ev.Data), "BSD_L1_WRAPPER_OK") {
			foundOutput = true
		}
	}
	if !foundBlock {
		t.Fatalf("expected EventCmdBlock over Unix PTY bridge, got %d events", len(events))
	}
	if !foundOutput {
		t.Fatalf("expected EventOutput containing BSD_L1_WRAPPER_OK over Unix PTY bridge")
	}
}

func TestPFGeneratorAndInjectionGuard(t *testing.T) {
	out, err := GeneratePFRules(PFConfig{
		BastionCIDRs: []string{"10.0.0.10", "10.88.0.0/24"},
		SSHPort:      2222,
		ExtInterface: "vtnet0",
	})
	if err != nil {
		t.Fatalf("GeneratePFRules failed: %v", err)
	}
	if !strings.Contains(out, "pass quick on lo0 all") ||
		!strings.Contains(out, "10.0.0.10/32, 10.88.0.0/24") ||
		!strings.Contains(out, "block drop in log quick on vtnet0 proto tcp from any to any port 2222") {
		t.Fatalf("unexpected pf rules:\n%s", out)
	}

	// 拒绝注入攻击
	for _, bad := range []PFConfig{
		{BastionCIDRs: []string{"10.0.0.1\npass all"}},
		{ExtInterface: "em0; reboot"},
		{AnchorName: `foo"bar`},
	} {
		if _, err := GeneratePFRules(bad); err == nil {
			t.Fatalf("expected error for malicious PFConfig %+v", bad)
		}
	}
}
