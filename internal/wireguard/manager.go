package wireguard

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"op-audit/internal/notify"
	"op-audit/internal/security"
	"op-audit/internal/store"

	"golang.org/x/crypto/curve25519"
)

var (
	reIfaceName = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,15}$`)
	rePortSpec  = regexp.MustCompile(`^(\*|\d{1,5}(-\d{1,5})?(,\d{1,5}(-\d{1,5})?)*)$`)
)

// GenerateKeyPair 生成标准 WireGuard Curve25519 (X25519) Base64 公私钥对
func GenerateKeyPair() (privB64, pubB64 string, err error) {
	var priv [32]byte
	if _, err := io.ReadFull(rand.Reader, priv[:]); err != nil {
		return "", "", err
	}
	// RFC 7748 WireGuard 标准私钥 clamping
	priv[0] &= 248
	priv[31] = (priv[31] & 127) | 64

	pub, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(priv[:]), base64.StdEncoding.EncodeToString(pub), nil
}

// GeneratePresharedKey 生成 256-bit WireGuard PresharedKey（抗量子增强防护）
func GeneratePresharedKey() (string, error) {
	var psk [32]byte
	if _, err := io.ReadFull(rand.Reader, psk[:]); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(psk[:]), nil
}

func ValidateInterfaceName(name string) error {
	if !reIfaceName.MatchString(name) {
		return fmt.Errorf("非法的 WireGuard 网卡名 %q（仅允许 1-15 位字母、数字、下划线或短横线）", name)
	}
	return nil
}

func ValidateACLRule(r *store.WGACLRule) error {
	r.Name = strings.TrimSpace(r.Name)
	r.SubjectType = strings.ToLower(strings.TrimSpace(r.SubjectType))
	r.SubjectVal = strings.TrimSpace(r.SubjectVal)
	r.DstCIDR = strings.TrimSpace(r.DstCIDR)
	r.Protocol = strings.ToLower(strings.TrimSpace(r.Protocol))
	r.PortRange = strings.TrimSpace(r.PortRange)
	r.Action = strings.ToUpper(strings.TrimSpace(r.Action))

	if r.Name == "" {
		return errors.New("ACL 规则名称不能为空")
	}
	switch r.SubjectType {
	case "all", "user", "group", "peer":
	default:
		return errors.New("subject_type 仅支持 all / user / group / peer")
	}
	if r.SubjectType != "all" && r.SubjectVal == "" {
		return errors.New("非 all 规则必须指定 subject_val")
	}
	if !strings.Contains(r.DstCIDR, "/") {
		if ip := net.ParseIP(r.DstCIDR); ip != nil && ip.To4() != nil {
			r.DstCIDR = ip.To4().String() + "/32"
		}
	}
	if _, _, err := net.ParseCIDR(r.DstCIDR); err != nil {
		return fmt.Errorf("目标网段 dst_cidr 格式无效: %q", r.DstCIDR)
	}
	switch r.Protocol {
	case "tcp", "udp", "icmp", "any":
	default:
		return errors.New("protocol 仅支持 tcp / udp / icmp / any")
	}
	if r.PortRange == "" {
		r.PortRange = "*"
	}
	if !rePortSpec.MatchString(r.PortRange) {
		return fmt.Errorf("端口范围格式无效: %q（如 22 / 80,443 / 3000-3100 / *）", r.PortRange)
	}
	if r.PortRange != "*" {
		for _, tok := range strings.Split(r.PortRange, ",") {
			if strings.Contains(tok, "-") {
				ps := strings.SplitN(tok, "-", 2)
				a, err1 := strconv.Atoi(ps[0])
				b, err2 := strconv.Atoi(ps[1])
				if err1 != nil || err2 != nil || a < 1 || b > 65535 || a > b {
					return fmt.Errorf("端口区间 %q 超出 1-65535", tok)
				}
			} else {
				p, err := strconv.Atoi(tok)
				if err != nil || p < 1 || p > 65535 {
					return fmt.Errorf("端口 %q 超出 1-65535", tok)
				}
			}
		}
	}
	if r.Action != "ALLOW" && r.Action != "DENY" {
		return errors.New("action 仅支持 ALLOW 或 DENY")
	}
	return nil
}

// AllocateNextVPNIP 从配置的 WireGuard 子网（如 10.88.0.0/24）中安全分配下一个未使用的固定 /32 IP
func AllocateNextVPNIP(subnetCIDR, serverVPNIP string, used []string) (string, error) {
	_, ipNet, err := net.ParseCIDR(strings.TrimSpace(subnetCIDR))
	if err != nil {
		return "", fmt.Errorf("无效的 VPN 网段 %q: %w", subnetCIDR, err)
	}
	ip4 := ipNet.IP.To4()
	if ip4 == nil {
		return "", errors.New("目前仅支持 IPv4 VPN 子网")
	}
	ones, bits := ipNet.Mask.Size()
	if bits != 32 || ones >= 30 {
		return "", errors.New("VPN 子网掩码过小（至少 /29）")
	}

	usedSet := make(map[string]bool, len(used)+1)
	if serverVPNIP != "" {
		usedSet[strings.TrimSpace(serverVPNIP)] = true
	}
	for _, u := range used {
		usedSet[strings.TrimSpace(strings.Split(u, "/")[0])] = true
	}

	base := binary.BigEndian.Uint32(ip4)
	total := uint32(1) << uint32(32-ones)
	// 从 .2 开始跳过网络号(.0)、服务端网关(.1)与广播地址(total-1)
	for offset := uint32(2); offset < total-1; offset++ {
		var cand [4]byte
		binary.BigEndian.PutUint32(cand[:], base+offset)
		s := net.IP(cand[:]).String()
		if !usedSet[s] {
			return s, nil
		}
	}
	return "", errors.New("VPN 子网 IP 地址池已耗尽")
}

func portMatchesSpec(port int, spec string) bool {
	spec = strings.TrimSpace(spec)
	if spec == "" || spec == "*" {
		return true
	}
	for _, tok := range strings.Split(spec, ",") {
		tok = strings.TrimSpace(tok)
		if strings.Contains(tok, "-") {
			ps := strings.SplitN(tok, "-", 2)
			lo, _ := strconv.Atoi(ps[0])
			hi, _ := strconv.Atoi(ps[1])
			if port >= lo && port <= hi {
				return true
			}
		} else if n, err := strconv.Atoi(tok); err == nil && n == port {
			return true
		}
	}
	return false
}

// EvaluateACL 评估某 WireGuard Peer 访问目标 IP:Port 是否被零信任策略放行或拦截
func EvaluateACL(
	cfg store.WGServerConfig,
	rules []store.WGACLRule,
	peer *store.WGPeer,
	userGroupIDs []uint,
	dstIP, proto string,
	dstPort int,
) (action, matchedRule string) {
	if peer == nil || !peer.Enabled {
		return "BLOCK", "WG-PEER-DISABLED"
	}
	if peer.ExpiresAt != nil && time.Now().After(*peer.ExpiresAt) {
		return "BLOCK", "WG-PEER-EXPIRED"
	}
	parsedDst := net.ParseIP(strings.TrimSpace(dstIP))
	if parsedDst == nil {
		return "BLOCK", "WG-INVALID-DST"
	}
	proto = strings.ToLower(strings.TrimSpace(proto))
	if proto == "" {
		proto = "tcp"
	}

	// 1. 始终放行访问堡垒机网关自身端口（如 10.88.0.1:8080 / 2222），确保所有运维可走全录像代理
	if strings.TrimSpace(dstIP) == strings.TrimSpace(cfg.ServerVPNIP) && proto == "tcp" && portMatchesSpec(dstPort, cfg.BastionPorts) {
		return "ALLOW", "WG-BASTION-PORT-ALLOW"
	}

	groupStrs := make(map[string]bool, len(userGroupIDs))
	for _, gid := range userGroupIDs {
		groupStrs[strconv.FormatUint(uint64(gid), 10)] = true
	}

	// 2. 按优先级遍历显式 ACL 规则
	for i := range rules {
		r := &rules[i]
		if !r.Enabled {
			continue
		}
		subjOK := false
		switch r.SubjectType {
		case "all":
			subjOK = true
		case "user":
			subjOK = strings.EqualFold(r.SubjectVal, peer.Username)
		case "group":
			subjOK = groupStrs[r.SubjectVal]
		case "peer":
			subjOK = r.SubjectVal == strconv.FormatUint(uint64(peer.ID), 10) || r.SubjectVal == peer.VPNIP
		}
		if !subjOK {
			continue
		}
		_, cidrNet, err := net.ParseCIDR(r.DstCIDR)
		if err != nil || !cidrNet.Contains(parsedDst) {
			continue
		}
		if r.Protocol != "any" && r.Protocol != proto {
			continue
		}
		if r.Protocol != "icmp" && !portMatchesSpec(dstPort, r.PortRange) {
			continue
		}
		if r.Action == "DENY" {
			return "BLOCK", "ACL:" + r.Name
		}
		return "ALLOW", "ACL:" + r.Name
	}

	// 3. 零信任默认兜底策略：开启 EnforceBastionOnly 时拒绝所有未显式授权的内网直连横向移动
	if cfg.EnforceBastionOnly {
		return "BLOCK", "WG-DEFAULT-ZERO-TRUST-DENY"
	}
	return "ALLOW", "WG-DEFAULT-ALLOW"
}

// Manager 管理 WireGuard 服务端密钥、客户端配置与二维码签发、Linux 内核 wg0 + nftables 同步及 conntrack 流审计
type Manager struct {
	store    *store.Store
	notifier *notify.Dispatcher
	mu       sync.Mutex
	seenFlow map[string]time.Time
	stopCh   chan struct{}
	once     sync.Once
}

func NewManager(st *store.Store, notifier *notify.Dispatcher) *Manager {
	m := &Manager{
		store:    st,
		notifier: notifier,
		seenFlow: make(map[string]time.Time),
		stopCh:   make(chan struct{}),
	}
	if st != nil {
		go m.telemetryLoop()
	}
	return m
}

func (m *Manager) Close() {
	if m == nil {
		return
	}
	m.once.Do(func() {
		close(m.stopCh)
	})
}

func (m *Manager) EnsureServerKeys() (store.WGServerConfig, error) {
	cfg := m.store.GetWGServerConfig()
	if cfg.PublicKey != "" && cfg.PrivateKeyEnc != "" {
		return cfg, nil
	}
	priv, pub, err := GenerateKeyPair()
	if err != nil {
		return cfg, err
	}
	vKey, err := m.store.GetOrCreateSSHVaultKey()
	if err != nil {
		return cfg, err
	}
	encPriv, err := security.EncryptSecret(vKey, priv)
	if err != nil {
		return cfg, err
	}
	cfg.PrivateKeyEnc = encPriv
	cfg.PublicKey = pub
	if err := m.store.SaveWGServerConfig(cfg); err != nil {
		return cfg, err
	}
	return cfg, nil
}

func (m *Manager) RenderClientConfig(cfg store.WGServerConfig, peer *store.WGPeer, clientPrivKey, psk string) string {
	var b strings.Builder
	b.WriteString("[Interface]\n")
	b.WriteString("# OpAudit Zero-Trust WireGuard Client (" + peer.Username + " / " + peer.DeviceName + ")\n")
	b.WriteString("PrivateKey = " + clientPrivKey + "\n")
	b.WriteString("Address = " + peer.VPNIP + "/32\n")
	if strings.TrimSpace(cfg.DNS) != "" {
		b.WriteString("DNS = " + strings.TrimSpace(cfg.DNS) + "\n")
	}
	b.WriteString("\n[Peer]\n")
	b.WriteString("PublicKey = " + cfg.PublicKey + "\n")
	if strings.TrimSpace(psk) != "" {
		b.WriteString("PresharedKey = " + strings.TrimSpace(psk) + "\n")
	}
	allowed := strings.TrimSpace(cfg.AllowedCIDRs)
	if allowed == "" {
		allowed = cfg.SubnetCIDR
	}
	b.WriteString("AllowedIPs = " + allowed + "\n")
	ep := strings.TrimSpace(cfg.PublicEndpoint)
	if ep == "" {
		ep = fmt.Sprintf("<YOUR_SERVER_PUBLIC_IP>:%d", cfg.ListenPort)
	}
	b.WriteString("Endpoint = " + ep + "\n")
	b.WriteString("PersistentKeepalive = 25\n")
	return b.String()
}

func (m *Manager) RenderServerWGConfig(includePrivateKey bool) (string, error) {
	cfg, err := m.EnsureServerKeys()
	if err != nil {
		return "", err
	}
	peers, err := m.store.ListWGPeers(0, true)
	if err != nil {
		return "", err
	}
	vKey, _ := m.store.GetOrCreateSSHVaultKey()

	var b strings.Builder
	b.WriteString("[Interface]\n")
	if includePrivateKey {
		priv, _ := security.DecryptSecret(vKey, cfg.PrivateKeyEnc)
		b.WriteString("PrivateKey = " + priv + "\n")
	} else {
		b.WriteString("# PrivateKey = <stored encrypted in DB; synced automatically by root service>\n")
	}
	b.WriteString(fmt.Sprintf("ListenPort = %d\n", cfg.ListenPort))

	now := time.Now()
	for _, p := range peers {
		if !p.Enabled {
			continue
		}
		if p.ExpiresAt != nil && now.After(*p.ExpiresAt) {
			continue
		}
		b.WriteString("\n[Peer]\n")
		b.WriteString(fmt.Sprintf("# %s (%s)\n", p.Username, p.DeviceName))
		b.WriteString("PublicKey = " + p.PublicKey + "\n")
		if includePrivateKey && p.PresharedKeyEnc != "" {
			if psk, decErr := security.DecryptSecret(vKey, p.PresharedKeyEnc); decErr == nil && psk != "" {
				b.WriteString("PresharedKey = " + psk + "\n")
			}
		}
		b.WriteString("AllowedIPs = " + p.VPNIP + "/32\n")
	}
	return b.String(), nil
}

// RenderNFTablesRuleset 生成防注入的安全 nftables 零信任隔离策略（方案 A 内核级强制拦截）
func (m *Manager) RenderNFTablesRuleset() (string, error) {
	cfg := m.store.GetWGServerConfig()
	if err := ValidateInterfaceName(cfg.InterfaceName); err != nil {
		return "", err
	}
	peers, _ := m.store.ListWGPeers(0, true)
	rules, _ := m.store.ListWGACLRules()

	// 构建用户组 -> Peer VPN IP 列表映射
	userPeers := make(map[string][]string)
	peerByID := make(map[string]string)
	userIDByName := make(map[string]uint)
	for _, p := range peers {
		if !p.Enabled {
			continue
		}
		if ip := net.ParseIP(p.VPNIP); ip == nil || ip.To4() == nil {
			continue
		}
		userPeers[strings.ToLower(p.Username)] = append(userPeers[strings.ToLower(p.Username)], p.VPNIP)
		peerByID[strconv.FormatUint(uint64(p.ID), 10)] = p.VPNIP
		userIDByName[strings.ToLower(p.Username)] = p.UserID
	}

	var b strings.Builder
	b.WriteString("# Generated by OpAudit WireGuard Zero-Trust Controller\n")
	b.WriteString("table inet op_audit_wg_acl\n")
	b.WriteString("delete table inet op_audit_wg_acl\n")
	b.WriteString("table inet op_audit_wg_acl {\n")
	b.WriteString("  chain forward {\n")
	b.WriteString("    type filter hook forward priority 0; policy accept;\n")
	b.WriteString("    ct state established,related accept\n")
	b.WriteString(fmt.Sprintf("    iifname != %q accept\n", cfg.InterfaceName))

	for _, r := range rules {
		if !r.Enabled || ValidateACLRule(&r) != nil {
			continue
		}
		var srcIPs []string
		switch r.SubjectType {
		case "all":
			srcIPs = []string{""}
		case "user":
			srcIPs = userPeers[strings.ToLower(r.SubjectVal)]
		case "peer":
			if ip := peerByID[r.SubjectVal]; ip != "" {
				srcIPs = []string{ip}
			}
		case "group":
			gid, _ := strconv.ParseUint(r.SubjectVal, 10, 64)
			for uname, ips := range userPeers {
				for _, ug := range m.store.ListUserGroupIDsForUser(userIDByName[uname]) {
					if uint64(ug) == gid {
						srcIPs = append(srcIPs, ips...)
						break
					}
				}
			}
		}
		verdict := "accept"
		if r.Action == "DENY" {
			verdict = `log prefix "OP_AUDIT_WG_DROP " drop`
		}
		for _, sip := range srcIPs {
			var clause strings.Builder
			clause.WriteString("    ")
			if sip != "" {
				clause.WriteString("ip saddr " + sip + " ")
			}
			clause.WriteString("ip daddr " + r.DstCIDR + " ")
			if r.Protocol == "tcp" || r.Protocol == "udp" {
				if r.PortRange != "*" {
					clause.WriteString(fmt.Sprintf("%s dport { %s } ", r.Protocol, r.PortRange))
				} else {
					clause.WriteString("meta l4proto " + r.Protocol + " ")
				}
			} else if r.Protocol == "icmp" {
				clause.WriteString("ip protocol icmp ")
			}
			clause.WriteString(verdict + "\n")
			b.WriteString(clause.String())
		}
	}

	if cfg.EnforceBastionOnly {
		b.WriteString(`    log prefix "OP_AUDIT_WG_ZERO_TRUST_DROP " drop` + "\n")
	}
	b.WriteString("  }\n")
	b.WriteString("}\n")
	return b.String(), nil
}

// SyncKernelInterface 方案 A：具备 root/CAP_NET_ADMIN 权限时将配置与 nftables ACL 原子下发到 Linux 内核 wg0
func (m *Manager) SyncKernelInterface(ctx context.Context) (synced bool, statusMsg string) {
	cfg, err := m.EnsureServerKeys()
	if err != nil {
		return false, "初始化 WireGuard 密钥失败: " + err.Error()
	}
	if !cfg.Enabled {
		cfg.KernelSynced = false
		cfg.KernelStatusMessage = "WireGuard 网关未启用（控制面待机）"
		_ = m.store.SaveWGServerConfig(cfg)
		return false, cfg.KernelStatusMessage
	}
	if err := ValidateInterfaceName(cfg.InterfaceName); err != nil {
		return false, err.Error()
	}
	if os.Geteuid() != 0 {
		cfg.KernelSynced = false
		cfg.KernelStatusMessage = fmt.Sprintf("当前以非 root 运行（控制面模式，%s/%s）：已就绪配置/二维码签发与流审计，可通过导出配置或 root 权限启用内核自动下发",
			runtime.GOOS, FirewallBackend())
		_ = m.store.SaveWGServerConfig(cfg)
		return false, cfg.KernelStatusMessage
	}
	if isBSDHost() {
		return m.syncKernelBSD(ctx, cfg)
	}
	if _, err := exec.LookPath("wg"); err != nil {
		cfg.KernelSynced = false
		cfg.KernelStatusMessage = "系统未安装 wireguard-tools (`wg` 命令)，请安装后点击立即同步"
		_ = m.store.SaveWGServerConfig(cfg)
		return false, cfg.KernelStatusMessage
	}

	wgConf, err := m.RenderServerWGConfig(true)
	if err != nil {
		return false, err.Error()
	}
	tmpFile, err := os.CreateTemp("", "ebpf-wg-*.conf")
	if err != nil {
		return false, err.Error()
	}
	tmpPath := tmpFile.Name()
	_ = tmpFile.Chmod(0600)
	_, _ = tmpFile.WriteString(wgConf)
	_ = tmpFile.Close()
	defer os.Remove(tmpPath)

	// 创建并拉起内核 wg0 网卡
	_ = exec.CommandContext(ctx, "ip", "link", "add", "dev", cfg.InterfaceName, "type", "wireguard").Run()
	_, ipNet, _ := net.ParseCIDR(cfg.SubnetCIDR)
	prefixLen := 24
	if ipNet != nil {
		prefixLen, _ = ipNet.Mask.Size()
	}
	_ = exec.CommandContext(ctx, "ip", "address", "replace", fmt.Sprintf("%s/%d", cfg.ServerVPNIP, prefixLen), "dev", cfg.InterfaceName).Run()
	if out, err := exec.CommandContext(ctx, "wg", "setconf", cfg.InterfaceName, tmpPath).CombinedOutput(); err != nil {
		msg := fmt.Sprintf("wg setconf 失败: %v (%s)", err, strings.TrimSpace(string(out)))
		cfg.KernelSynced = false
		cfg.KernelStatusMessage = msg
		_ = m.store.SaveWGServerConfig(cfg)
		return false, msg
	}
	_ = exec.CommandContext(ctx, "ip", "link", "set", "up", "dev", cfg.InterfaceName).Run()

	// 下发 nftables 零信任 ACL
	nftNote := "（未检测到 nft，仅完成 wg0 同步）"
	if _, err := exec.LookPath("nft"); err == nil {
		if nftRules, rErr := m.RenderNFTablesRuleset(); rErr == nil {
			cmd := exec.CommandContext(ctx, "nft", "-f", "-")
			cmd.Stdin = strings.NewReader(nftRules)
			if out, nErr := cmd.CombinedOutput(); nErr != nil {
				nftNote = fmt.Sprintf("（nftables 下发告警: %s）", strings.TrimSpace(string(out)))
			} else {
				nftNote = " + nftables 零信任 ACL 已生效"
			}
		}
	}

	cfg.KernelSynced = true
	cfg.KernelStatusMessage = fmt.Sprintf("Linux 内核态 %s 已激活 (UDP :%d)%s", cfg.InterfaceName, cfg.ListenPort, nftNote)
	_ = m.store.SaveWGServerConfig(cfg)
	return true, cfg.KernelStatusMessage
}

func (m *Manager) telemetryLoop() {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-m.stopCh:
			return
		case <-ticker.C:
			m.CollectTelemetryOnce(context.Background())
		}
	}
}

// CollectTelemetryOnce 采集内核 wg0 Peer 在线握手流量 + /proc/net/nf_conntrack VPN 访问流审计
func (m *Manager) CollectTelemetryOnce(ctx context.Context) {
	cfg := m.store.GetWGServerConfig()
	if !cfg.Enabled || ValidateInterfaceName(cfg.InterfaceName) != nil {
		return
	}

	// 1. 采集内核 Peer 在线握手与流量统计（Linux/FreeBSD 走 wg show dump；OpenBSD 走原生 ifconfig wg0）
	if os.Geteuid() == 0 {
		if runtime.GOOS == "openbsd" {
			if out, err := exec.CommandContext(ctx, "ifconfig", cfg.InterfaceName).Output(); err == nil {
				m.ParseOpenBSDIfconfigWG(string(out))
			}
		} else if out, err := exec.CommandContext(ctx, "wg", "show", cfg.InterfaceName, "dump").Output(); err == nil {
			sc := bufio.NewScanner(bytes.NewReader(out))
			first := true
			for sc.Scan() {
				if first {
					first = false
					continue
				}
				cols := strings.Split(sc.Text(), "\t")
				if len(cols) < 7 {
					continue
				}
				pubKey := cols[0]
				endpoint := cols[2]
				hsUnix, _ := strconv.ParseInt(cols[4], 10, 64)
				rx, _ := strconv.ParseInt(cols[5], 10, 64)
				tx, _ := strconv.ParseInt(cols[6], 10, 64)
				var hsPtr *time.Time
				if hsUnix > 0 {
					t := time.Unix(hsUnix, 0)
					hsPtr = &t
				}
				m.store.UpdateWGPeerStatsByPubKey(pubKey, endpoint, hsPtr, rx, tx)
			}
		}
	}

	// 2. 采集 L3/L4 VPN 访问流审计（Linux 读 /proc/net/nf_conntrack；BSD 读 pfctl -ss 状态表）
	if isBSDHost() {
		if os.Geteuid() == 0 {
			if out, err := exec.CommandContext(ctx, "pfctl", "-ss").Output(); err == nil {
				m.ParsePFStatesOutput(string(out), cfg)
			}
		}
	} else {
		m.ParseConntrackFile("/proc/net/nf_conntrack", cfg)
	}
}

// ParseConntrackFile 从 Linux 内核 conntrack 表中解析属于 WireGuard 网段的连接流并落库（支持单元测试直接喂样本文件）
func (m *Manager) ParseConntrackFile(path string, cfg store.WGServerConfig) int {
	_, vpnNet, err := net.ParseCIDR(cfg.SubnetCIDR)
	if err != nil {
		return 0
	}
	f, err := os.Open(path)
	if err != nil {
		return 0
	}
	defer f.Close()

	added := 0
	now := time.Now()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 6 {
			continue
		}
		proto := strings.ToLower(fields[2])
		if proto != "tcp" && proto != "udp" && proto != "icmp" {
			continue
		}
		var srcIP, dstIP string
		var dstPort int
		var bytesSent, bytesRecv int64
		seenSrc := false
		for _, tok := range fields {
			if strings.HasPrefix(tok, "src=") && !seenSrc {
				srcIP = strings.TrimPrefix(tok, "src=")
				seenSrc = true
			} else if strings.HasPrefix(tok, "dst=") && dstIP == "" {
				dstIP = strings.TrimPrefix(tok, "dst=")
			} else if strings.HasPrefix(tok, "dport=") && dstPort == 0 {
				dstPort, _ = strconv.Atoi(strings.TrimPrefix(tok, "dport="))
			} else if strings.HasPrefix(tok, "bytes=") {
				v, _ := strconv.ParseInt(strings.TrimPrefix(tok, "bytes="), 10, 64)
				if bytesSent == 0 {
					bytesSent = v
				} else if bytesRecv == 0 {
					bytesRecv = v
				}
			}
		}
		parsedSrc := net.ParseIP(srcIP)
		if parsedSrc == nil || !vpnNet.Contains(parsedSrc) || srcIP == cfg.ServerVPNIP {
			continue
		}
		flowKey := fmt.Sprintf("%s->%s:%d/%s", srcIP, dstIP, dstPort, proto)
		m.mu.Lock()
		last, exists := m.seenFlow[flowKey]
		if exists && now.Sub(last) < 60*time.Second {
			m.mu.Unlock()
			continue
		}
		m.seenFlow[flowKey] = now
		m.mu.Unlock()

		logEntry := &store.WGFlowLog{
			VPNIP:      srcIP,
			DstIP:      dstIP,
			DstPort:    dstPort,
			Protocol:   proto,
			BytesSent:  bytesSent,
			BytesRecv:  bytesRecv,
			Action:     "ALLOW",
			MatchedRule: "conntrack",
			OccurredAt: now,
		}
		if err := m.store.CreateWGFlowLog(logEntry); err == nil {
			added++
		}
	}
	if added > 0 {
		log.Printf("[WG-AUDIT] captured %d WireGuard VPN flows from conntrack", added)
	}
	return added
}
