package store

import (
	"encoding/json"
	"errors"
	"strings"
	"time"

	"gorm.io/gorm"
)

// ==================== Phase 4: WireGuard VPN 持久化与录像自动归因 ====================

func (s *Store) GetWGServerConfig() WGServerConfig {
	def := WGServerConfig{
		Enabled:            false,
		InterfaceName:      "wg0",
		ListenPort:         51820,
		SubnetCIDR:         "10.88.0.0/24",
		ServerVPNIP:        "10.88.0.1",
		PublicEndpoint:     "",
		DNS:                "",
		AllowedCIDRs:       "10.88.0.0/24",
		EnforceBastionOnly: true,
		BastionPorts:       "8080,2222",
		AutoApplyKernel:    true,
	}
	var setting SystemSetting
	if err := s.db.First(&setting, "`key` = ?", "wg_server_config").Error; err != nil {
		return def
	}
	var parsed WGServerConfig
	if err := json.Unmarshal([]byte(setting.Value), &parsed); err != nil {
		return def
	}
	if parsed.InterfaceName == "" {
		parsed.InterfaceName = "wg0"
	}
	if parsed.ListenPort <= 0 {
		parsed.ListenPort = 51820
	}
	if parsed.SubnetCIDR == "" {
		parsed.SubnetCIDR = "10.88.0.0/24"
	}
	if parsed.ServerVPNIP == "" {
		parsed.ServerVPNIP = "10.88.0.1"
	}
	if parsed.BastionPorts == "" {
		parsed.BastionPorts = "8080,2222"
	}
	return parsed
}

func (s *Store) SaveWGServerConfig(cfg WGServerConfig) error {
	raw, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	return s.db.Save(&SystemSetting{
		Key:       "wg_server_config",
		Value:     string(raw),
		UpdatedAt: time.Now(),
	}).Error
}

func (s *Store) ListWGPeers(userID uint, allUsers bool) ([]WGPeer, error) {
	tx := s.db.Order("id DESC")
	if !allUsers {
		tx = tx.Where("user_id = ?", userID)
	}
	var items []WGPeer
	if err := tx.Find(&items).Error; err != nil {
		return nil, err
	}
	cutoff := time.Now().Add(-3 * time.Minute)
	for i := range items {
		if items[i].Enabled && items[i].LastHandshakeAt != nil && items[i].LastHandshakeAt.After(cutoff) {
			items[i].Online = true
		}
	}
	return items, nil
}

func (s *Store) GetWGPeerByID(id uint) (*WGPeer, error) {
	var p WGPeer
	err := s.db.First(&p, id).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrNotFound
	}
	return &p, err
}

func (s *Store) GetWGPeerByVPNIP(vpnIP string) (*WGPeer, error) {
	var p WGPeer
	err := s.db.Where("vpn_ip = ?", strings.TrimSpace(vpnIP)).First(&p).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrNotFound
	}
	return &p, err
}

func (s *Store) CreateWGPeer(p *WGPeer) error {
	return s.db.Select("*").Create(p).Error
}

func (s *Store) UpdateWGPeer(id uint, updates map[string]any) (*WGPeer, error) {
	if _, err := s.GetWGPeerByID(id); err != nil {
		return nil, err
	}
	updates["updated_at"] = time.Now()
	if err := s.db.Model(&WGPeer{}).Where("id = ?", id).Updates(updates).Error; err != nil {
		return nil, err
	}
	return s.GetWGPeerByID(id)
}

func (s *Store) UpdateWGPeerStatsByPubKey(pubKey, endpoint string, handshakeAt *time.Time, rx, tx int64) {
	updates := map[string]any{
		"rx_bytes":   rx,
		"tx_bytes":   tx,
		"updated_at": time.Now(),
	}
	if endpoint != "" && endpoint != "(none)" {
		updates["last_endpoint"] = endpoint
	}
	if handshakeAt != nil && !handshakeAt.IsZero() {
		updates["last_handshake_at"] = handshakeAt
	}
	_ = s.db.Model(&WGPeer{}).Where("public_key = ?", pubKey).Updates(updates).Error
}

func (s *Store) DeleteWGPeer(id uint) error {
	res := s.db.Delete(&WGPeer{}, id)
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) ListWGACLRules() ([]WGACLRule, error) {
	var items []WGACLRule
	err := s.db.Order("priority ASC, id ASC").Find(&items).Error
	return items, err
}

func (s *Store) CreateWGACLRule(r *WGACLRule) error {
	return s.db.Select("*").Create(r).Error
}

func (s *Store) DeleteWGACLRule(id uint) error {
	res := s.db.Delete(&WGACLRule{}, id)
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return ErrNotFound
	}
	return nil
}

// CreateWGFlowLog 记录 VPN L3/L4 访问流并自动反查关联堡垒机 SSH / 目标机 eBPF TTY / 桌面录屏会话 ID
func (s *Store) CreateWGFlowLog(l *WGFlowLog) error {
	if l.OccurredAt.IsZero() {
		l.OccurredAt = time.Now()
	}
	if l.PeerID == 0 && l.VPNIP != "" {
		if peer, err := s.GetWGPeerByVPNIP(l.VPNIP); err == nil {
			l.PeerID = peer.ID
			l.Username = peer.Username
			l.DeviceName = peer.DeviceName
		}
	}
	if l.LinkedSessionID == nil && l.Action == "ALLOW" {
		s.correlateFlowToRecording(l)
	}
	return s.db.Create(l).Error
}

// correlateFlowToRecording 按 VPN IP、目标主机及时间窗口自动关联可回放的 SSH / eBPF TTY / RDP 录像
func (s *Store) correlateFlowToRecording(l *WGFlowLog) {
	winStart := l.OccurredAt.Add(-15 * time.Minute)
	winEnd := l.OccurredAt.Add(15 * time.Minute)

	// 1. 优先匹配从该 VPN IP 发起的 WebSSH / :2222 堡垒机录像会话
	var sshSess SSHSession
	if err := s.db.Where("(client_ip = ? OR (web_username = ? AND host = ?)) AND started_at >= ? AND started_at <= ?",
		l.VPNIP, l.Username, l.DstIP, winStart, winEnd).
		Order("started_at DESC").First(&sshSess).Error; err == nil {
		id := sshSess.ID
		l.LinkedSessionType = "ssh"
		l.LinkedSessionID = &id
		return
	}

	// 2. 匹配图形桌面 RDP / VNC 录屏会话
	var deskSess DesktopSession
	if err := s.db.Where("(client_ip = ? OR (web_username = ? AND host = ?)) AND started_at >= ? AND started_at <= ?",
		l.VPNIP, l.Username, l.DstIP, winStart, winEnd).
		Order("started_at DESC").First(&deskSess).Error; err == nil {
		id := deskSess.ID
		l.LinkedSessionType = "desktop"
		l.LinkedSessionID = &id
		return
	}

	// 3. 兜底匹配目标机 eBPF + BPF LSM Agent 捕获的直连 SSH TTY 录像（按目标主机 IP + 时间窗口）
	var ttySess TTYSession
	if err := s.db.Where("host_ip = ? AND started_at >= ? AND started_at <= ?",
		l.DstIP, winStart, winEnd).
		Order("started_at DESC").First(&ttySess).Error; err == nil {
		id := ttySess.ID
		l.LinkedSessionType = "tty"
		l.LinkedSessionID = &id
	}
}

func (s *Store) ListWGFlowLogs(q WGFlowQuery) ([]WGFlowLog, int64, error) {
	page, pageSize := normalizePagination(q.Page, q.PageSize)
	tx := s.db.Model(&WGFlowLog{})
	if kw := strings.TrimSpace(q.Q); kw != "" {
		like := "%" + kw + "%"
		tx = tx.Where("username LIKE ? OR device_name LIKE ? OR vpn_ip LIKE ? OR dst_ip LIKE ? OR matched_rule LIKE ?",
			like, like, like, like, like)
	}
	if u := strings.TrimSpace(q.Username); u != "" {
		tx = tx.Where("username = ?", u)
	}
	if ip := strings.TrimSpace(q.VPNIP); ip != "" {
		tx = tx.Where("vpn_ip = ?", ip)
	}
	if dip := strings.TrimSpace(q.DstIP); dip != "" {
		tx = tx.Where("dst_ip = ?", dip)
	}
	if act := strings.TrimSpace(q.Action); act != "" {
		tx = tx.Where("action = ?", strings.ToUpper(act))
	}
	var total int64
	if err := tx.Count(&total).Error; err != nil {
		return nil, 0, err
	}
	var items []WGFlowLog
	err := tx.Order("occurred_at DESC, id DESC").Offset((page - 1) * pageSize).Limit(pageSize).Find(&items).Error
	// 对历史未关联记录尝试动态反查一次关联录像
	for i := range items {
		if items[i].LinkedSessionID == nil && items[i].Action == "ALLOW" {
			s.correlateFlowToRecording(&items[i])
		}
	}
	return items, total, err
}
