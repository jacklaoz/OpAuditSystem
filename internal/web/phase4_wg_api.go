package web

import (
	"context"
	"fmt"
	"net/http"
	"runtime"
	"strconv"
	"strings"
	"time"

	"op-audit/internal/security"
	"op-audit/internal/store"
	"op-audit/internal/wireguard"

	"github.com/gin-gonic/gin"
)

func (s *Server) registerPhase4WireGuardRoutes(authed, admin *gin.RouterGroup) {
	// 普通登录用户可查看/管理自己的 WireGuard 设备与流审计
	authed.GET("/vpn/wg/status", s.handleGetWGStatus)
	authed.GET("/vpn/wg/peers", s.handleListWGPeers)
	authed.POST("/vpn/wg/peers", s.handleCreateWGPeer)
	authed.DELETE("/vpn/wg/peers/:id", s.handleDeleteWGPeer)
	authed.GET("/vpn/wg/flows", s.handleListWGFlows)

	// 管理员：服务端网关配置、内核 wg0+nftables 同步、ACL 规则管理、实时 ACL 仿真与流上报
	admin.PUT("/vpn/wg/config", s.handleUpdateWGConfig)
	admin.POST("/vpn/wg/sync", s.handleSyncWGKernel)
	admin.GET("/vpn/wg/export-server-conf", s.handleExportWGServerConf)
	admin.PUT("/vpn/wg/peers/:id/toggle", s.handleToggleWGPeer)

	admin.GET("/vpn/wg/acl", s.handleListWGACLRules)
	admin.POST("/vpn/wg/acl", s.handleCreateWGACLRule)
	admin.DELETE("/vpn/wg/acl/:id", s.handleDeleteWGACLRule)
	admin.POST("/vpn/wg/acl/check", s.handleCheckWGACL)
	admin.POST("/vpn/wg/flows/record", s.handleRecordWGFlow)
}

func (s *Server) handleGetWGStatus(c *gin.Context) {
	cfg, err := s.wgMgr.EnsureServerKeys()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	peers, _ := s.opts.Store.ListWGPeers(0, true)
	rules, _ := s.opts.Store.ListWGACLRules()
	onlineCnt := 0
	for _, p := range peers {
		if p.Online {
			onlineCnt++
		}
	}
	c.JSON(http.StatusOK, gin.H{
		"config":           cfg,
		"total_peers":      len(peers),
		"online_peers":     onlineCnt,
		"acl_count":        len(rules),
		"server_os":        runtime.GOOS,
		"firewall_backend": wireguard.FirewallBackend(),
	})
}

func (s *Server) handleUpdateWGConfig(c *gin.Context) {
	var req struct {
		Enabled            *bool  `json:"enabled"`
		InterfaceName      string `json:"interface_name"`
		ListenPort         int    `json:"listen_port"`
		SubnetCIDR         string `json:"subnet_cidr"`
		ServerVPNIP        string `json:"server_vpn_ip"`
		PublicEndpoint     string `json:"public_endpoint"`
		DNS                string `json:"dns"`
		AllowedCIDRs       string `json:"allowed_cidrs"`
		EnforceBastionOnly *bool  `json:"enforce_bastion_only"`
		BastionPorts       string `json:"bastion_ports"`
		AutoApplyKernel    *bool  `json:"auto_apply_kernel"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "参数格式错误"})
		return
	}
	cfg, err := s.wgMgr.EnsureServerKeys()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if req.InterfaceName != "" {
		if err := wireguard.ValidateInterfaceName(req.InterfaceName); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		cfg.InterfaceName = req.InterfaceName
	}
	if req.ListenPort > 0 && req.ListenPort <= 65535 {
		cfg.ListenPort = req.ListenPort
	}
	if req.SubnetCIDR != "" {
		cfg.SubnetCIDR = strings.TrimSpace(req.SubnetCIDR)
	}
	if req.ServerVPNIP != "" {
		cfg.ServerVPNIP = strings.TrimSpace(req.ServerVPNIP)
	}
	cfg.PublicEndpoint = strings.TrimSpace(req.PublicEndpoint)
	cfg.DNS = strings.TrimSpace(req.DNS)
	if req.AllowedCIDRs != "" {
		cfg.AllowedCIDRs = strings.TrimSpace(req.AllowedCIDRs)
	}
	if req.BastionPorts != "" {
		cfg.BastionPorts = strings.TrimSpace(req.BastionPorts)
	}
	if req.Enabled != nil {
		cfg.Enabled = *req.Enabled
	}
	if req.EnforceBastionOnly != nil {
		cfg.EnforceBastionOnly = *req.EnforceBastionOnly
	}
	if req.AutoApplyKernel != nil {
		cfg.AutoApplyKernel = *req.AutoApplyKernel
	}
	if err := s.opts.Store.SaveWGServerConfig(cfg); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	var synced bool
	var statusMsg string
	if cfg.Enabled && cfg.AutoApplyKernel {
		synced, statusMsg = s.wgMgr.SyncKernelInterface(c.Request.Context())
	}

	u := currentUser(c)
	s.opts.Store.RecordOpLog(u.ID, u.Username, u.Role, "WG_CONFIG_UPDATE", "wireguard:"+cfg.InterfaceName,
		fmt.Sprintf("enabled=%v subnet=%s bastion_only=%v synced=%v", cfg.Enabled, cfg.SubnetCIDR, cfg.EnforceBastionOnly, synced), c.ClientIP(), "success")
	c.JSON(http.StatusOK, gin.H{
		"config":        s.opts.Store.GetWGServerConfig(),
		"kernel_synced": synced,
		"message":       statusMsg,
	})
}

func (s *Server) handleSyncWGKernel(c *gin.Context) {
	synced, msg := s.wgMgr.SyncKernelInterface(c.Request.Context())
	c.JSON(http.StatusOK, gin.H{"ok": true, "kernel_synced": synced, "message": msg})
}

func (s *Server) handleExportWGServerConf(c *gin.Context) {
	wgConf, err := s.wgMgr.RenderServerWGConfig(false)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	nftRules, err := s.wgMgr.RenderNFTablesRuleset()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	pfRules, err := s.wgMgr.RenderPFRuleset()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"wg_conf":          wgConf,
		"nft_rules":        nftRules,
		"pf_rules":         pfRules,
		"server_os":        runtime.GOOS,
		"firewall_backend": wireguard.FirewallBackend(),
	})
}

func (s *Server) handleListWGPeers(c *gin.Context) {
	u := currentUser(c)
	all := u.Role == store.RoleAdmin
	items, err := s.opts.Store.ListWGPeers(u.ID, all)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": items})
}

func (s *Server) handleCreateWGPeer(c *gin.Context) {
	var req struct {
		UserID     uint   `json:"user_id"` // 仅管理员可替他人签发
		DeviceName string `json:"device_name" binding:"required"`
		ExpiresAt  string `json:"expires_at"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请填写设备名称"})
		return
	}
	actor := currentUser(c)
	targetUser := actor
	if req.UserID > 0 && req.UserID != actor.ID {
		if actor.Role != store.RoleAdmin {
			c.JSON(http.StatusForbidden, gin.H{"error": "仅管理员可为其他用户签发 VPN 设备配置"})
			return
		}
		u2, err := s.opts.Store.GetUserByID(req.UserID)
		if err != nil {
			c.JSON(http.StatusNotFound, gin.H{"error": "目标用户不存在"})
			return
		}
		targetUser = u2
	}

	exp, err := parseOptionalTime(req.ExpiresAt)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	cfg, err := s.wgMgr.EnsureServerKeys()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	allPeers, _ := s.opts.Store.ListWGPeers(0, true)
	usedIPs := make([]string, 0, len(allPeers))
	for _, p := range allPeers {
		usedIPs = append(usedIPs, p.VPNIP)
	}
	vpnIP, err := wireguard.AllocateNextVPNIP(cfg.SubnetCIDR, cfg.ServerVPNIP, usedIPs)
	if err != nil {
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
		return
	}

	cliPriv, cliPub, err := wireguard.GenerateKeyPair()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "生成客户端密钥失败"})
		return
	}
	psk, err := wireguard.GeneratePresharedKey()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "生成 PSK 失败"})
		return
	}
	vKey, _ := s.vaultKeyBytes()
	encPSK, _ := security.EncryptSecret(vKey, psk)

	peer := &store.WGPeer{
		UserID:          targetUser.ID,
		Username:        targetUser.Username,
		DeviceName:      strings.TrimSpace(req.DeviceName),
		VPNIP:           vpnIP,
		PublicKey:       cliPub,
		PresharedKeyEnc: encPSK,
		Enabled:         true,
		ExpiresAt:       exp,
		CreatedBy:       actor.Username,
	}
	if err := s.opts.Store.CreateWGPeer(peer); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	// 客户端私钥仅在此处一次性组装下发 .conf 与离线二维码，服务端永不保存客户端私钥！
	clientConf := s.wgMgr.RenderClientConfig(cfg, peer, cliPriv, psk)
	cliPriv = ""
	qrDataURL, _ := security.BuildQRCodeDataURL(clientConf)

	if cfg.Enabled && cfg.AutoApplyKernel {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			s.wgMgr.SyncKernelInterface(ctx)
		}()
	}

	s.opts.Store.RecordOpLog(actor.ID, actor.Username, actor.Role, "WG_PEER_CREATE", "wg_peer:"+peer.VPNIP,
		fmt.Sprintf("签发 WireGuard 设备 %s (%s -> %s)", peer.DeviceName, peer.Username, peer.VPNIP), c.ClientIP(), "success")

	c.JSON(http.StatusCreated, gin.H{
		"peer":        peer,
		"client_conf": clientConf,
		"qr_data_url": qrDataURL,
	})
}

func (s *Server) handleToggleWGPeer(c *gin.Context) {
	id, err := parseUintParam(c, "id")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid peer id"})
		return
	}
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "参数格式错误"})
		return
	}
	peer, err := s.opts.Store.UpdateWGPeer(id, map[string]any{"enabled": req.Enabled})
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "VPN 设备不存在"})
		return
	}
	if cfg := s.opts.Store.GetWGServerConfig(); cfg.Enabled && cfg.AutoApplyKernel {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			s.wgMgr.SyncKernelInterface(ctx)
		}()
	}
	c.JSON(http.StatusOK, gin.H{"peer": peer})
}

func (s *Server) handleDeleteWGPeer(c *gin.Context) {
	id, err := parseUintParam(c, "id")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid peer id"})
		return
	}
	peer, err := s.opts.Store.GetWGPeerByID(id)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "VPN 设备不存在"})
		return
	}
	actor := currentUser(c)
	if actor.Role != store.RoleAdmin && peer.UserID != actor.ID {
		c.JSON(http.StatusForbidden, gin.H{"error": "无权吊销其他用户的 VPN 设备"})
		return
	}
	if err := s.opts.Store.DeleteWGPeer(id); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if cfg := s.opts.Store.GetWGServerConfig(); cfg.Enabled && cfg.AutoApplyKernel {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			s.wgMgr.SyncKernelInterface(ctx)
		}()
	}
	s.opts.Store.RecordOpLog(actor.ID, actor.Username, actor.Role, "WG_PEER_REVOKE", "wg_peer:"+peer.VPNIP,
		fmt.Sprintf("吊销 VPN 设备 %s (%s)", peer.DeviceName, peer.Username), c.ClientIP(), "success")
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) handleListWGACLRules(c *gin.Context) {
	items, err := s.opts.Store.ListWGACLRules()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": items})
}

func (s *Server) handleCreateWGACLRule(c *gin.Context) {
	var req struct {
		Name        string `json:"name" binding:"required"`
		Priority    int    `json:"priority"`
		Enabled     *bool  `json:"enabled"`
		SubjectType string `json:"subject_type" binding:"required"`
		SubjectVal  string `json:"subject_val"`
		DstCIDR     string `json:"dst_cidr" binding:"required"`
		Protocol    string `json:"protocol"`
		PortRange   string `json:"port_range"`
		Action      string `json:"action"`
		Comment     string `json:"comment"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请填写完整的 VPN ACL 规则参数"})
		return
	}
	en := true
	if req.Enabled != nil {
		en = *req.Enabled
	}
	prio := req.Priority
	if prio <= 0 {
		prio = 100
	}
	u := currentUser(c)
	rule := &store.WGACLRule{
		Name:        req.Name,
		Priority:    prio,
		Enabled:     en,
		SubjectType: req.SubjectType,
		SubjectVal:  req.SubjectVal,
		DstCIDR:     req.DstCIDR,
		Protocol:    req.Protocol,
		PortRange:   req.PortRange,
		Action:      req.Action,
		Comment:     strings.TrimSpace(req.Comment),
		CreatedBy:   u.Username,
	}
	if rule.Protocol == "" {
		rule.Protocol = "tcp"
	}
	if rule.Action == "" {
		rule.Action = "ALLOW"
	}
	if err := wireguard.ValidateACLRule(rule); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if err := s.opts.Store.CreateWGACLRule(rule); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if cfg := s.opts.Store.GetWGServerConfig(); cfg.Enabled && cfg.AutoApplyKernel {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			s.wgMgr.SyncKernelInterface(ctx)
		}()
	}
	c.JSON(http.StatusCreated, gin.H{"rule": rule})
}

func (s *Server) handleDeleteWGACLRule(c *gin.Context) {
	id, err := parseUintParam(c, "id")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid rule id"})
		return
	}
	if err := s.opts.Store.DeleteWGACLRule(id); err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "ACL 规则不存在"})
		return
	}
	if cfg := s.opts.Store.GetWGServerConfig(); cfg.Enabled && cfg.AutoApplyKernel {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			s.wgMgr.SyncKernelInterface(ctx)
		}()
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// handleCheckWGACL 实时仿真检验某 VPN Peer 访问某内网目标 IP:Port 的策略判决结果
func (s *Server) handleCheckWGACL(c *gin.Context) {
	var req struct {
		VPNIP    string `json:"vpn_ip" binding:"required"`
		DstIP    string `json:"dst_ip" binding:"required"`
		DstPort  int    `json:"dst_port"`
		Protocol string `json:"protocol"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请提供 vpn_ip 与 dst_ip"})
		return
	}
	peer, err := s.opts.Store.GetWGPeerByVPNIP(req.VPNIP)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "未找到该 VPN IP 对应的客户端设备"})
		return
	}
	cfg := s.opts.Store.GetWGServerConfig()
	rules, _ := s.opts.Store.ListWGACLRules()
	gids := s.opts.Store.ListUserGroupIDsForUser(peer.UserID)
	action, matched := wireguard.EvaluateACL(cfg, rules, peer, gids, req.DstIP, req.Protocol, req.DstPort)
	c.JSON(http.StatusOK, gin.H{
		"action":       action,
		"matched_rule": matched,
		"peer":         peer.Username + "/" + peer.DeviceName,
	})
}

// handleRecordWGFlow 写入单条 WireGuard 流审计（支持外部 nftables/eBPF 采集器上报并自动联动 ACL + 录像归因 + 高危告警）
func (s *Server) handleRecordWGFlow(c *gin.Context) {
	var req struct {
		VPNIP     string `json:"vpn_ip" binding:"required"`
		DstIP     string `json:"dst_ip" binding:"required"`
		DstPort   int    `json:"dst_port"`
		Protocol  string `json:"protocol"`
		BytesSent int64  `json:"bytes_sent"`
		BytesRecv int64  `json:"bytes_recv"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "缺少 vpn_ip 或 dst_ip"})
		return
	}
	peer, err := s.opts.Store.GetWGPeerByVPNIP(req.VPNIP)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "未知的 WireGuard VPN IP"})
		return
	}
	cfg := s.opts.Store.GetWGServerConfig()
	rules, _ := s.opts.Store.ListWGACLRules()
	gids := s.opts.Store.ListUserGroupIDsForUser(peer.UserID)
	proto := req.Protocol
	if proto == "" {
		proto = "tcp"
	}
	action, matched := wireguard.EvaluateACL(cfg, rules, peer, gids, req.DstIP, proto, req.DstPort)

	flow := &store.WGFlowLog{
		PeerID:      peer.ID,
		Username:    peer.Username,
		DeviceName:  peer.DeviceName,
		VPNIP:       peer.VPNIP,
		DstIP:       req.DstIP,
		DstPort:     req.DstPort,
		Protocol:    proto,
		BytesSent:   req.BytesSent,
		BytesRecv:   req.BytesRecv,
		Action:      action,
		MatchedRule: matched,
		OccurredAt:  time.Now(),
	}
	if err := s.opts.Store.CreateWGFlowLog(flow); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	if action == "BLOCK" {
		rnd, _ := store.RandomHex(5)
		ev := &store.AuditEvent{
			EventUID:   fmt.Sprintf("wg-%d-%s", time.Now().UnixNano(), rnd),
			AgentID:    "wireguard-gateway",
			Hostname:   cfg.InterfaceName,
			HostIP:     peer.VPNIP,
			EventType:  "BLOCKED",
			Source:     "wireguard:acl(DROP)",
			RuleID:     matched,
			Severity:   "HIGH",
			Action:     "KILL",
			Username:   peer.Username,
			TTYName:    cfg.InterfaceName,
			Binary:     proto,
			Target:     fmt.Sprintf("%s:%d", req.DstIP, req.DstPort),
			OccurredAt: time.Now(),
		}
		_ = s.opts.Store.CreateAuditEvent(ev)
		s.NotifyAuditEvent(ev)
	}
	c.JSON(http.StatusCreated, gin.H{"flow": flow})
}

func (s *Server) handleListWGFlows(c *gin.Context) {
	u := currentUser(c)
	page, _ := strconv.Atoi(c.Query("page"))
	pageSize, _ := strconv.Atoi(c.Query("page_size"))
	q := store.WGFlowQuery{
		Q:        c.Query("q"),
		Username: c.Query("username"),
		VPNIP:    c.Query("vpn_ip"),
		DstIP:    c.Query("dst_ip"),
		Action:   c.Query("action"),
		Page:     page,
		PageSize: pageSize,
	}
	// 普通用户仅可查看自己的 VPN 流审计
	if u.Role != store.RoleAdmin {
		q.Username = u.Username
	}
	items, total, err := s.opts.Store.ListWGFlowLogs(q)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": items, "total": total, "page": max(1, page), "page_size": max(20, pageSize)})
}
