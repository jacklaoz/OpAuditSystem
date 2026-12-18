package web_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"op-audit/internal/store"
	"op-audit/internal/web"
	"op-audit/internal/wireguard"
)

func TestPhase4WireGuardZeroTrustACLFlowAndRecordingLinkE2E(t *testing.T) {
	dir := t.TempDir()
	recordsDir := filepath.Join(dir, "records")
	_ = os.MkdirAll(recordsDir, 0750)
	rulesPath := filepath.Join(dir, "rules.yaml")
	_ = os.WriteFile(rulesPath, []byte("version: \"3.0\"\nrecording:\n  enabled: true\n"), 0640)

	st, err := store.Open(filepath.Join(dir, "phase4_wg.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()
	_, _ = st.EnsureDefaultUsers("Admin@123456", "Viewer@123456")

	webSrv := web.NewServer(web.ServerOptions{
		Store:      st,
		RulesPath:  rulesPath,
		RecordsDir: recordsDir,
		JWTSecret:  "phase4-wg-e2e-jwt-secret-0123456789abcd",
	})
	defer webSrv.Close()

	httpSrv := httptest.NewServer(webSrv.Engine())
	defer httpSrv.Close()

	doJSON := func(method, path, token string, body any) (int, string, map[string]any) {
		var r io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			r = bytes.NewReader(b)
		}
		req, _ := http.NewRequest(method, httpSrv.URL+path, r)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		var out map[string]any
		_ = json.Unmarshal(raw, &out)
		return resp.StatusCode, string(raw), out
	}

	_, _, aLogin := doJSON("POST", "/api/v1/auth/login", "", map[string]string{"username": "admin", "password": "Admin@123456"})
	adminTok := aLogin["token"].(string)
	_, _, vLogin := doJSON("POST", "/api/v1/auth/login", "", map[string]string{"username": "viewer", "password": "Viewer@123456"})
	viewerTok := vLogin["token"].(string)

	// ==================== 1. 安全防注入校验 & RBAC 隔离 ====================
	// viewer 不得修改服务端 WireGuard 配置或 ACL
	if c, _, _ := doJSON("PUT", "/api/v1/vpn/wg/config", viewerTok, map[string]any{"enabled": true}); c != http.StatusForbidden {
		t.Fatalf("expected viewer WG config update 403, got %d", c)
	}
	// 网卡名防命令注入
	if c, _, _ := doJSON("PUT", "/api/v1/vpn/wg/config", adminTok, map[string]any{"interface_name": "wg0;rm -rf /"}); c != http.StatusBadRequest {
		t.Fatalf("SECURITY FAILURE: malicious wg interface_name should return 400, got %d", c)
	}
	// ACL 规则防 nftables 注入
	if c, _, _ := doJSON("POST", "/api/v1/vpn/wg/acl", adminTok, map[string]any{
		"name": "inject", "subject_type": "all", "dst_cidr": "10.0.0.0/24; flush ruleset", "protocol": "tcp", "port_range": "22", "action": "ALLOW",
	}); c != http.StatusBadRequest {
		t.Fatalf("SECURITY FAILURE: malicious ACL dst_cidr should return 400, got %d", c)
	}
	if c, _, _ := doJSON("POST", "/api/v1/vpn/wg/acl", adminTok, map[string]any{
		"name": "inject-port", "subject_type": "all", "dst_cidr": "10.0.0.0/24", "protocol": "tcp", "port_range": "22; drop", "action": "ALLOW",
	}); c != http.StatusBadRequest {
		t.Fatalf("SECURITY FAILURE: malicious ACL port_range should return 400, got %d", c)
	}

	// ==================== 2. 启用 WireGuard 网关 + Curve25519 密钥与离线二维码签发 ====================
	code, rawCfg, cfgRes := doJSON("PUT", "/api/v1/vpn/wg/config", adminTok, map[string]any{
		"enabled":              true,
		"interface_name":       "wg0",
		"listen_port":          51820,
		"subnet_cidr":          "10.88.0.0/24",
		"server_vpn_ip":        "10.88.0.1",
		"public_endpoint":      "vpn.corp.example:51820",
		"allowed_cidrs":        "10.88.0.0/24,10.0.12.0/24",
		"enforce_bastion_only": true,
		"bastion_ports":        "8080,2222",
		"auto_apply_kernel":    false, // 单元测试不修改宿主机真实网卡
	})
	if code != 200 || strings.Contains(rawCfg, "PrivateKey") || strings.Contains(rawCfg, "private_key") {
		t.Fatalf("update WG config failed or leaked private key: %d %s", code, rawCfg)
	}
	srvPubKey := cfgRes["config"].(map[string]any)["public_key"].(string)
	if rawPub, err := base64.StdEncoding.DecodeString(srvPubKey); err != nil || len(rawPub) != 32 {
		t.Fatalf("expected valid 32-byte Curve25519 server public key, got %q", srvPubKey)
	}

	// viewer 自助签发个人 WireGuard 设备
	code, _, peerRes := doJSON("POST", "/api/v1/vpn/wg/peers", viewerTok, map[string]any{
		"device_name": "Viewer-MacBook",
	})
	if code != http.StatusCreated {
		t.Fatalf("create WG peer failed: %d %v", code, peerRes)
	}
	peerObj := peerRes["peer"].(map[string]any)
	vpnIP := peerObj["vpn_ip"].(string)
	clientConf := peerRes["client_conf"].(string)
	qrData := peerRes["qr_data_url"].(string)
	if vpnIP != "10.88.0.2" || !strings.Contains(clientConf, "PrivateKey = ") || !strings.Contains(clientConf, "PresharedKey = ") || !strings.HasPrefix(qrData, "data:image/png;base64,") {
		t.Fatalf("unexpected issued peer config/qr: ip=%s", vpnIP)
	}

	// 核验列表接口绝不回传客户端私钥或 PSK
	code, rawPeers, _ := doJSON("GET", "/api/v1/vpn/wg/peers", adminTok, nil)
	if code != 200 || strings.Contains(rawPeers, "PresharedKey") || strings.Contains(rawPeers, "preshared_key") {
		t.Fatalf("SECURITY FAILURE: WG peer list leaked preshared key: %s", rawPeers)
	}

	// ==================== 3. 零信任默认隔离 + 显式 ACL + nftables 生成验证 ====================
	// 3.1 默认放行堡垒机 :2222 端口（强制汇聚全录像）
	code, _, chkBastion := doJSON("POST", "/api/v1/vpn/wg/acl/check", adminTok, map[string]any{
		"vpn_ip": vpnIP, "dst_ip": "10.88.0.1", "dst_port": 2222, "protocol": "tcp",
	})
	if code != 200 || chkBastion["action"] != "ALLOW" {
		t.Fatalf("expected bastion port 2222 ALLOW, got %d %v", code, chkBastion)
	}

	// 3.2 默认阻断直连内网生产机横向移动 (10.0.12.50:22)
	code, _, chkDeny := doJSON("POST", "/api/v1/vpn/wg/acl/check", adminTok, map[string]any{
		"vpn_ip": vpnIP, "dst_ip": "10.0.12.50", "dst_port": 22, "protocol": "tcp",
	})
	if code != 200 || chkDeny["action"] != "BLOCK" {
		t.Fatalf("SECURITY FAILURE: default zero-trust should BLOCK direct internal SSH, got %d %v", code, chkDeny)
	}

	// 3.3 添加显式白名单允许 viewer 直连 10.0.12.50/32:22（配合目标机 eBPF Agent 录像归因）
	code, _, _ = doJSON("POST", "/api/v1/vpn/wg/acl", adminTok, map[string]any{
		"name": "allow-viewer-direct-prod50", "priority": 10,
		"subject_type": "user", "subject_val": "viewer",
		"dst_cidr": "10.0.12.50/32", "protocol": "tcp", "port_range": "22", "action": "ALLOW",
	})
	if code != http.StatusCreated {
		t.Fatalf("create WG ACL rule failed: %d", code)
	}
	code, _, chkAllow := doJSON("POST", "/api/v1/vpn/wg/acl/check", adminTok, map[string]any{
		"vpn_ip": vpnIP, "dst_ip": "10.0.12.50", "dst_port": 22, "protocol": "tcp",
	})
	if code != 200 || chkAllow["action"] != "ALLOW" {
		t.Fatalf("expected explicit ALLOW rule to match, got %d %v", code, chkAllow)
	}

	// 校验导出的 nftables 与 BSD pf(4) 防火墙脚本均包含准确的放行与默认零信任拦截规则
	code, _, expRes := doJSON("GET", "/api/v1/vpn/wg/export-server-conf", adminTok, nil)
	if code != 200 {
		t.Fatalf("export wg server conf failed: %d", code)
	}
	nft := expRes["nft_rules"].(string)
	if !strings.Contains(nft, "table inet op_audit_wg_acl") || !strings.Contains(nft, "ip saddr 10.88.0.2 ip daddr 10.0.12.50/32 tcp dport { 22 } accept") || !strings.Contains(nft, "OP_AUDIT_WG_ZERO_TRUST_DROP") {
		t.Fatalf("unexpected nftables ruleset:\n%s", nft)
	}
	pf, _ := expRes["pf_rules"].(string)
	if !strings.Contains(pf, "pass in quick on wg0 inet proto tcp from 10.88.0.2 to 10.0.12.50/32 port 22 keep state") || !strings.Contains(pf, "block drop in log quick on wg0 all") {
		t.Fatalf("unexpected BSD pf(4) ruleset:\n%s", pf)
	}
	if expRes["firewall_backend"] == "" || expRes["server_os"] == "" {
		t.Fatalf("expected server_os & firewall_backend metadata in export response: %v", expRes)
	}

	// ==================== 4. VPN 流审计 + 与目标机 eBPF TTY 录像自动关联 + conntrack 解析 ====================
	// 模拟目标机 10.0.12.50 上的 eBPF Agent 录制了一条直连 TTY 录像
	ttySess := &store.TTYSession{
		SessionUID: "agent-prod50:direct_ssh_wg.cast.gz",
		AgentID:    "agent-prod50",
		Hostname:   "prod-50",
		HostIP:     "10.0.12.50",
		SessionKey: "1_pts2_1000",
		TTYName:    "pts2",
		Username:   "ops",
		FileName:   "direct_ssh_wg.cast.gz",
		FilePath:   filepath.Join(recordsDir, "direct_ssh_wg.cast.gz"),
		Status:     store.SessionStatusArchived,
		StartedAt:  time.Now(),
	}
	if err := st.CreateSession(ttySess); err != nil {
		t.Fatalf("create eBPF tty session: %v", err)
	}

	// 上报一条被零信任拦截的横向探测流量 (10.88.0.2 -> 10.0.12.99:3306)
	code, _, blkFlow := doJSON("POST", "/api/v1/vpn/wg/flows/record", adminTok, map[string]any{
		"vpn_ip": vpnIP, "dst_ip": "10.0.12.99", "dst_port": 3306, "protocol": "tcp",
	})
	if code != http.StatusCreated || blkFlow["flow"].(map[string]any)["action"] != "BLOCK" {
		t.Fatalf("expected blocked VPN flow recorded, got %d %v", code, blkFlow)
	}

	// 上报一条白名单放行的直连 SSH 流量 (10.88.0.2 -> 10.0.12.50:22) -> 应自动归因关联到 eBPF 录像 ttySess.ID！
	code, _, okFlow := doJSON("POST", "/api/v1/vpn/wg/flows/record", adminTok, map[string]any{
		"vpn_ip": vpnIP, "dst_ip": "10.0.12.50", "dst_port": 22, "protocol": "tcp", "bytes_sent": 4096, "bytes_recv": 16384,
	})
	if code != http.StatusCreated {
		t.Fatalf("record allowed WG flow failed: %d %v", code, okFlow)
	}
	flowObj := okFlow["flow"].(map[string]any)
	if flowObj["linked_session_type"] != "tty" || uint(flowObj["linked_session_id"].(float64)) != ttySess.ID {
		t.Fatalf("expected VPN flow to auto-correlate with eBPF TTY recording #%d, got %v", ttySess.ID, flowObj)
	}

	// 验证 Linux /proc/net/nf_conntrack 真实格式解析器
	ctSample := filepath.Join(dir, "nf_conntrack_sample")
	sampleLines := "ipv4     2 tcp      6 431999 ESTABLISHED src=10.88.0.2 dst=10.0.12.50 sport=51234 dport=22 packets=20 bytes=2048 src=10.0.12.50 dst=10.88.0.2 sport=22 dport=51234 packets=18 bytes=8192 [ASSURED]\n" +
		"ipv4     2 tcp      6 100 ESTABLISHED src=192.168.1.5 dst=8.8.8.8 sport=44444 dport=443 packets=5 bytes=512\n"
	_ = os.WriteFile(ctSample, []byte(sampleLines), 0640)
	wgMgr := wireguard.NewManager(st, nil)
	defer wgMgr.Close()
	if parsed := wgMgr.ParseConntrackFile(ctSample, st.GetWGServerConfig()); parsed != 1 {
		t.Fatalf("expected exactly 1 VPN flow parsed from conntrack sample, got %d", parsed)
	}

	// 验证拦截事件已同步入审计日志中心
	code, rawEvs, _ := doJSON("GET", "/api/v1/events?source=wireguard", adminTok, nil)
	if code != 200 || !strings.Contains(rawEvs, "10.0.12.99:3306") {
		t.Fatalf("expected WireGuard blocked flow in central audit events, got %d %s", code, rawEvs)
	}
}
