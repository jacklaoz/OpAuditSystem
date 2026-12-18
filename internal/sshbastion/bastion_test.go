package sshbastion

import (
	"testing"

	"op-audit/internal/rules"
	"op-audit/internal/store"
)

func TestAESGCMVaultRoundTrip(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	secret := "S3cr3t!Passw0rd#中文"
	enc, err := EncryptSecret(key, secret)
	if err != nil {
		t.Fatalf("EncryptSecret failed: %v", err)
	}
	if enc == secret || enc == "" {
		t.Fatalf("expected encrypted output, got %q", enc)
	}
	dec, err := DecryptSecret(key, enc)
	if err != nil {
		t.Fatalf("DecryptSecret failed: %v", err)
	}
	if dec != secret {
		t.Fatalf("mismatch: want %q, got %q", secret, dec)
	}
	// 错误密钥必须解密失败
	badKey := append([]byte(nil), key...)
	badKey[0] ^= 0xff
	if _, err := DecryptSecret(badKey, enc); err == nil {
		t.Fatalf("expected decryption with wrong key to fail")
	}
}

func TestLineAuditParserAndPasswordRedaction(t *testing.T) {
	p := NewLineAuditParser()

	// 1. 常规命令 + 退格 + 方向键转义序列忽略
	p.ObserveStdout([]byte("ops@prod:~$ "))
	cmds := p.FeedInput("ls -lx\x7fa\x1b[D\x1b[C\r")
	if len(cmds) != 1 || cmds[0].Command != "ls -la" || cmds[0].Redacted {
		t.Fatalf("unexpected parsed command: %+v", cmds)
	}

	// 2. 密码提示符检测与自动脱敏
	p.ObserveStdout([]byte("[sudo] password for ops: "))
	cmds = p.FeedInput("SuperSecret123\r")
	if len(cmds) != 1 || !cmds[0].Redacted || cmds[0].Command != "[PASSWORD REDACTED]" {
		t.Fatalf("expected password redaction, got %+v", cmds)
	}

	// 3. 退出密码提示回到普通提示符
	p.ObserveStdout([]byte("root@prod:~# "))
	cmds = p.FeedInput("whoami\r")
	if len(cmds) != 1 || cmds[0].Command != "whoami" || cmds[0].Redacted {
		t.Fatalf("expected normal command after prompt, got %+v", cmds)
	}

	// 4. 全屏应用 (alt-screen, 如 vim) 期间不产生命令噪音
	p.ObserveStdout([]byte("\x1b[?1049h"))
	if got := p.FeedInput("jjjj:wq\r"); len(got) != 0 {
		t.Fatalf("expected no commands in alt-screen, got %+v", got)
	}
	p.ObserveStdout([]byte("\x1b[?1049lroot@prod:~# "))
	if got := p.FeedInput("id\r"); len(got) != 1 || got[0].Command != "id" {
		t.Fatalf("expected command after leaving alt-screen, got %+v", got)
	}
}

func TestEvaluateCommandAgainstRules(t *testing.T) {
	cfg, err := rules.ParseConfigYAML([]byte(`
command_rules:
  - id: "RULE-RM-002"
    name: "禁止递归删除核心目录"
    enabled: true
    binary: "rm"
    require_recursive_flag: true
    action: "KILL"
    severity: "HIGH"
    targets:
      - path: "/data"
        match_mode: "prefix"
  - id: "RULE-POWER-001"
    name: "关机重启审计"
    enabled: true
    binaries: ["reboot", "shutdown"]
    action: "ALERT"
    severity: "HIGH"
`))
	if err != nil {
		t.Fatalf("parse yaml: %v", err)
	}

	// 普通安全命令
	v := EvaluateCommand("ls -la /data", true, cfg)
	if v.Action != store.SSHCmdActionAllow || v.RiskLevel != store.SSHRiskNormal {
		t.Fatalf("expected ALLOW/NORMAL for ls, got %+v", v)
	}

	// 参数重排 + sudo + 路径穿越 -> 命中 KILL 阻断
	v = EvaluateCommand("sudo rm /tmp/../data -rf", true, cfg)
	if v.Action != store.SSHCmdActionBlock || v.MatchedRule != "RULE-RM-002" {
		t.Fatalf("expected BLOCK/RULE-RM-002, got %+v", v)
	}

	// 高危重定向覆写 /etc/shadow -> 命中 SSH-REDIR-001 阻断
	v = EvaluateCommand("echo hacked > /etc/shadow", true, cfg)
	if v.Action != store.SSHCmdActionBlock || v.MatchedRule != "SSH-REDIR-001" {
		t.Fatalf("expected BLOCK/SSH-REDIR-001, got %+v", v)
	}

	// 仅告警规则 -> ALERT
	v = EvaluateCommand("sudo reboot", true, cfg)
	if v.Action != store.SSHCmdActionAlert || v.MatchedRule != "RULE-POWER-001" {
		t.Fatalf("expected ALERT/RULE-POWER-001, got %+v", v)
	}

	// 关闭阻断开关时，KILL 规则降级为 ALERT
	v = EvaluateCommand("rm -rf /data", false, cfg)
	if v.Action != store.SSHCmdActionAlert {
		t.Fatalf("expected ALERT when blockEnabled=false, got %+v", v)
	}
}
