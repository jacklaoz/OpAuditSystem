package wireguard

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"op-audit/internal/store"
)

func TestBSDPFRulesetAndPFStateFlowTelemetry(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "wg_bsd_test.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()
	_, _ = st.EnsureDefaultUsers("Admin@123456", "Viewer@123456")

	mgr := NewManager(st, nil)
	defer mgr.Close()

	cfg, err := mgr.EnsureServerKeys()
	if err != nil {
		t.Fatalf("EnsureServerKeys: %v", err)
	}
	cfg.Enabled = true
	cfg.InterfaceName = "wg0"
	cfg.SubnetCIDR = "10.88.0.0/24"
	cfg.ServerVPNIP = "10.88.0.1"
	cfg.BastionPorts = "8080,2222"
	cfg.EnforceBastionOnly = true
	if err := st.SaveWGServerConfig(cfg); err != nil {
		t.Fatalf("SaveWGServerConfig: %v", err)
	}

	// 签发测试 Peer (10.88.0.2)
	_, peerPub, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	peer := &store.WGPeer{
		UserID:     1,
		Username:   "admin",
		DeviceName: "freebsd-laptop",
		VPNIP:      "10.88.0.2",
		PublicKey:  peerPub,
		Enabled:    true,
		CreatedBy:  "admin",
	}
	if err := st.CreateWGPeer(peer); err != nil {
		t.Fatalf("CreateWGPeer: %v", err)
	}

	// 添加 ALLOW (含端口段 8000-8080 -> BSD pf 8000:8080) 与 DENY 规则
	if err := st.CreateWGACLRule(&store.WGACLRule{
		Name:        "AllowAppPorts",
		Priority:    10,
		Enabled:     true,
		SubjectType: "user",
		SubjectVal:  "admin",
		DstCIDR:     "10.0.12.50/32",
		Protocol:    "tcp",
		PortRange:   "22,8000-8080",
		Action:      "ALLOW",
		CreatedBy:   "admin",
	}); err != nil {
		t.Fatalf("CreateWGACLRule ALLOW: %v", err)
	}
	if err := st.CreateWGACLRule(&store.WGACLRule{
		Name:        "DenyDB",
		Priority:    20,
		Enabled:     true,
		SubjectType: "all",
		DstCIDR:     "10.0.20.0/24",
		Protocol:    "tcp",
		PortRange:   "3306",
		Action:      "DENY",
		CreatedBy:   "admin",
	}); err != nil {
		t.Fatalf("CreateWGACLRule DENY: %v", err)
	}

	// 1. 验证 BSD pf(4) 零信任锚点渲染
	pfRules, err := mgr.RenderPFRuleset()
	if err != nil {
		t.Fatalf("RenderPFRuleset: %v", err)
	}
	for _, want := range []string{
		"pass in quick on wg0 inet proto tcp from 10.88.0.0/24 to 10.88.0.1 port { 8080, 2222 } keep state",
		"pass in quick on wg0 inet proto tcp from 10.88.0.2 to 10.0.12.50/32 port { 22, 8000:8080 } keep state",
		"block drop in log quick on wg0 inet proto tcp from 10.88.0.0/24 to 10.0.20.0/24 port 3306",
		"block drop in log quick on wg0 all",
	} {
		if !strings.Contains(pfRules, want) {
			t.Fatalf("missing expected pf(4) clause %q in:\n%s", want, pfRules)
		}
	}

	// 2. 验证 OpenBSD 原生 `ifconfig wg0` 遥测解析
	openbsdIfconfig := `wg0: flags=80c3<UP,BROADCAST,RUNNING,NOARP,MULTICAST> mtu 1420
	index 6 priority 0 llprio 3
	wgport 51820
	wgpubkey ` + cfg.PublicKey + `
	wgpeer ` + peer.PublicKey + `
		wgendpoint 203.0.113.9 54321
		tx: 4096, rx: 16384
		last handshake: 12 seconds ago
		wgaip 10.88.0.2/32
	inet 10.88.0.1 netmask 0xffffff00
`
	if n := mgr.ParseOpenBSDIfconfigWG(openbsdIfconfig); n != 1 {
		t.Fatalf("expected 1 peer parsed from OpenBSD ifconfig, got %d", n)
	}
	peersAfter, _ := st.ListWGPeers(0, true)
	if len(peersAfter) != 1 || peersAfter[0].RxBytes != 16384 || peersAfter[0].TxBytes != 4096 || peersAfter[0].LastEndpoint != "203.0.113.9:54321" || !peersAfter[0].Online {
		t.Fatalf("unexpected peer telemetry after OpenBSD ifconfig parse: %+v", peersAfter)
	}

	// 3. 验证 FreeBSD/OpenBSD `pfctl -ss` 状态表解析 + 去重 + 自动关联 SSH 录像
	sshSess := &store.SSHSession{
		SessionUID:  "ssh-bsd-pf-1",
		AssetName:   "freebsd-app-01",
		Host:        "10.0.12.50",
		Port:        22,
		RemoteUser:  "root",
		WebUserID:   1,
		WebUsername: "admin",
		ClientIP:    "10.88.0.2",
		Status:      store.SSHSessionActive,
		StartedAt:   time.Now().Add(-10 * time.Second),
	}
	if err := st.CreateSSHSession(sshSess); err != nil {
		t.Fatalf("CreateSSHSession: %v", err)
	}

	pfStates := `all tcp 10.88.0.2:55110 -> 10.0.12.50:22 ESTABLISHED:ESTABLISHED
wg0 tcp 10.0.12.50:22 <- 10.88.0.2:55110 ESTABLISHED:ESTABLISHED
all udp 10.88.0.2:41234 (198.51.100.1:41234) -> 10.0.12.53:53 SINGLE:MULTIPLE
all tcp 10.88.0.1:8080 -> 10.88.0.2:55110 ESTABLISHED:ESTABLISHED
all tcp 192.168.1.99:50000 -> 1.1.1.1:443 ESTABLISHED:ESTABLISHED
`
	added := mgr.ParsePFStatesOutput(pfStates, cfg)
	if added != 2 {
		t.Fatalf("expected 2 unique VPN flows from pfctl -ss (1 tcp + 1 udp, deduped reverse arrow), got %d", added)
	}
	// 再次重复喂相同状态表，60s 去重窗口应返回 0
	if dup := mgr.ParsePFStatesOutput(pfStates, cfg); dup != 0 {
		t.Fatalf("expected 0 duplicate flows within 60s dedup window, got %d", dup)
	}

	flows, total, err := st.ListWGFlowLogs(store.WGFlowQuery{VPNIP: "10.88.0.2", Page: 1, PageSize: 20})
	if err != nil || total != 2 {
		t.Fatalf("expected 2 WGFlowLog rows, total=%d err=%v", total, err)
	}
	linked := false
	for _, fl := range flows {
		if fl.DstIP == "10.0.12.50" && fl.DstPort == 22 && fl.LinkedSessionType == "ssh" && fl.LinkedSessionID != nil && *fl.LinkedSessionID == sshSess.ID {
			linked = true
		}
	}
	if !linked {
		t.Fatalf("expected pfctl -ss flow to auto-link to SSH session #%d, got %+v", sshSess.ID, flows)
	}
}
