package sensor

import (
	"errors"
	"fmt"
	"net"
	"regexp"
	"strings"
)

var safeIfaceRe = regexp.MustCompile(`^[a-zA-Z0-9_.:-]{1,24}$`)

// PFConfig 描述 BSD pf(4) 零信任 SSH 防绕过锚点规则生成参数
type PFConfig struct {
	BastionCIDRs []string // 允许直连 SSH 的中心堡垒机 IP / WireGuard 网段（如 10.0.0.10/32, 10.88.0.0/24）
	SSHPort      int      // 本机 sshd 监听端口（默认 22）
	ExtInterface string   // 可选外网接口名（如 vtnet0 / em0 / igb0），留空对全接口生效
	AnchorName   string   // pf anchor 名称（默认 op_audit）
}

func validateCIDROrIP(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errors.New("empty IP/CIDR")
	}
	if strings.Contains(s, "/") {
		_, ipNet, err := net.ParseCIDR(s)
		if err != nil {
			return "", fmt.Errorf("invalid CIDR %q: %w", s, err)
		}
		return ipNet.String(), nil
	}
	ip := net.ParseIP(s)
	if ip == nil {
		return "", fmt.Errorf("invalid IP %q", s)
	}
	if ip.To4() != nil {
		return ip.String() + "/32", nil
	}
	return ip.String() + "/128", nil
}

// GeneratePFRules 生成注入安全的 FreeBSD / OpenBSD / NetBSD pf(4) 防绕过策略（禁止非堡垒机直连 SSH）
func GeneratePFRules(cfg PFConfig) (string, error) {
	port := cfg.SSHPort
	if port <= 0 || port > 65535 {
		port = 22
	}
	anchor := strings.TrimSpace(cfg.AnchorName)
	if anchor == "" {
		anchor = "op_audit"
	}
	if !safeIfaceRe.MatchString(anchor) {
		return "", fmt.Errorf("invalid pf anchor name %q", anchor)
	}

	ifaceClause := ""
	if iface := strings.TrimSpace(cfg.ExtInterface); iface != "" {
		if !safeIfaceRe.MatchString(iface) {
			return "", fmt.Errorf("invalid interface name %q", iface)
		}
		ifaceClause = " on " + iface
	}

	var validCIDRs []string
	for _, raw := range cfg.BastionCIDRs {
		for _, part := range strings.Split(raw, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			norm, err := validateCIDROrIP(part)
			if err != nil {
				return "", err
			}
			validCIDRs = append(validCIDRs, norm)
		}
	}

	var b strings.Builder
	b.WriteString(fmt.Sprintf("# OpAudit BSD pf(4) 零信任防绕过规则 (anchor %q)\n", anchor))
	b.WriteString("# 用法：\n")
	b.WriteString("#   1. 保存至 /etc/pf.anchors/op_audit\n")
	b.WriteString(fmt.Sprintf("#   2. 在 /etc/pf.conf 中加入:\n#        anchor %q\n#        load anchor %q from \"/etc/pf.anchors/op_audit\"\n", anchor, anchor))
	b.WriteString("#   3. 执行 pfctl -nf /etc/pf.conf && pfctl -f /etc/pf.conf\n\n")
	b.WriteString("# 放行本机环回（保障 BSD Agent 反向 SSH 隧道正常转发至 127.0.0.1:" + fmt.Sprintf("%d", port) + "）\n")
	b.WriteString("pass quick on lo0 all\n\n")

	if len(validCIDRs) > 0 {
		b.WriteString(fmt.Sprintf("table <audit_bastions> persist { %s }\n", strings.Join(validCIDRs, ", ")))
		b.WriteString(fmt.Sprintf("pass in quick%s proto tcp from <audit_bastions> to any port %d keep state\n", ifaceClause, port))
	} else {
		b.WriteString("# 未指定外部堡垒机 IP：仅允许通过本机 Agent 反向 SSH 隧道 (lo0) 访问本机 SSH\n")
	}
	b.WriteString(fmt.Sprintf("block drop in log quick%s proto tcp from any to any port %d\n", ifaceClause, port))
	return b.String(), nil
}

// GenerateForceCommandSnippet 生成跨 BSD 通用的 sshd_config ForceCommand 同步审计与录像配置指引
func GenerateForceCommandSnippet(binaryPath, rulesPath, recordsDir, spoolDir, socketPath string) string {
	if strings.TrimSpace(binaryPath) == "" {
		binaryPath = "/usr/local/bin/op-audit"
	}
	if strings.TrimSpace(rulesPath) == "" {
		rulesPath = "/usr/local/etc/op-audit/rules.yaml"
	}
	if strings.TrimSpace(recordsDir) == "" {
		recordsDir = "/var/db/op-audit/records"
	}
	if strings.TrimSpace(spoolDir) == "" {
		spoolDir = "/var/db/op-audit/spool"
	}
	if strings.TrimSpace(socketPath) == "" {
		socketPath = "/var/run/op-audit/pty.sock"
	}
	return fmt.Sprintf(`# 将以下片段加入 /etc/ssh/sshd_config 末尾后执行 sshd -t && service sshd reload (或 rcctl reload sshd):
# 所有直连或经堡垒机进入的 SSH 会话都将自动受 rules.yaml 同步拦截并录制 .cast.gz 回传中心
Match all
    ForceCommand %s -mode pty-wrapper -rules %s -records %s -spool-dir %s -pty-socket %s
`, binaryPath, rulesPath, recordsDir, spoolDir, socketPath)
}
