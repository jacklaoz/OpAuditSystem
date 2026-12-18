package store

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"

	"gorm.io/gorm"
)

// GetOrCreateSSHVaultKey 返回用于 AES-256-GCM 加密 SSH 资产凭证的 32 字节主密钥（持久化于 system_settings）
func (s *Store) GetOrCreateSSHVaultKey() ([]byte, error) {
	var setting SystemSetting
	err := s.db.First(&setting, "`key` = ?", "ssh_vault_key").Error
	if err == nil && len(setting.Value) == 64 {
		if raw, decErr := hex.DecodeString(setting.Value); decErr == nil && len(raw) == 32 {
			return raw, nil
		}
	}
	hexKey, err := RandomHex(32)
	if err != nil {
		return nil, err
	}
	setting = SystemSetting{Key: "ssh_vault_key", Value: hexKey, UpdatedAt: time.Now()}
	if err := s.db.Save(&setting).Error; err != nil {
		return nil, err
	}
	raw, _ := hex.DecodeString(hexKey)
	return raw, nil
}

// MarkStaleSSHSessionsClosed 进程重启后将异常残留的 active WebSSH 会话标记为 closed
func (s *Store) MarkStaleSSHSessionsClosed() {
	now := time.Now()
	_ = s.db.Model(&SSHSession{}).
		Where("status = ?", SSHSessionActive).
		Updates(map[string]any{
			"status":     SSHSessionClosed,
			"ended_at":   now,
			"updated_at": now,
		}).Error
}

func fillAssetSecretFlags(a *SSHAsset) {
	a.HasSecret = strings.TrimSpace(a.EncryptedSecret) != ""
	a.HasPassphrase = strings.TrimSpace(a.EncryptedPassphrase) != ""
}

func (s *Store) ListSSHAssets(q SSHAssetQuery, isAdmin bool) ([]SSHAsset, []string, error) {
	db := s.db.Model(&SSHAsset{})
	if !isAdmin {
		db = db.Where("allow_viewer = ?", true)
	}
	if g := strings.TrimSpace(q.GroupName); g != "" {
		db = db.Where("group_name = ?", g)
	}
	if kw := strings.TrimSpace(q.Q); kw != "" {
		like := "%" + kw + "%"
		db = db.Where("name LIKE ? OR host LIKE ? OR username LIKE ? OR tags LIKE ? OR description LIKE ?", like, like, like, like, like)
	}

	var items []SSHAsset
	if err := db.Order("group_name ASC, id DESC").Find(&items).Error; err != nil {
		return nil, nil, err
	}
	for i := range items {
		fillAssetSecretFlags(&items[i])
	}

	var groups []string
	gdb := s.db.Model(&SSHAsset{})
	if !isAdmin {
		gdb = gdb.Where("allow_viewer = ?", true)
	}
	_ = gdb.Distinct("group_name").Order("group_name ASC").Pluck("group_name", &groups).Error
	return items, groups, nil
}

func (s *Store) GetSSHAssetByID(id uint) (*SSHAsset, error) {
	var a SSHAsset
	if err := s.db.First(&a, id).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	fillAssetSecretFlags(&a)
	return &a, nil
}

func (s *Store) CreateSSHAsset(a *SSHAsset) error {
	if a.Port <= 0 || a.Port > 65535 {
		a.Port = 22
	}
	if strings.TrimSpace(a.GroupName) == "" {
		a.GroupName = "default"
	}
	if strings.TrimSpace(a.Username) == "" {
		a.Username = "root"
	}
	if strings.TrimSpace(a.AuthType) == "" {
		a.AuthType = SSHAuthManual
	}
	if err := s.db.Create(a).Error; err != nil {
		return err
	}
	fillAssetSecretFlags(a)
	return nil
}

func (s *Store) UpdateSSHAsset(id uint, updates map[string]any) (*SSHAsset, error) {
	if _, err := s.GetSSHAssetByID(id); err != nil {
		return nil, err
	}
	updates["updated_at"] = time.Now()
	if err := s.db.Model(&SSHAsset{}).Where("id = ?", id).Updates(updates).Error; err != nil {
		return nil, err
	}
	return s.GetSSHAssetByID(id)
}

func (s *Store) DeleteSSHAsset(id uint) error {
	res := s.db.Delete(&SSHAsset{}, id)
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) TouchSSHAssetConnected(id uint, fingerprint string, now time.Time) error {
	updates := map[string]any{
		"last_connected_at": now,
		"updated_at":        now,
	}
	if strings.TrimSpace(fingerprint) != "" {
		updates["host_key_fingerprint"] = fingerprint
	}
	return s.db.Model(&SSHAsset{}).Where("id = ?", id).Updates(updates).Error
}

// ImportAgentsAsSSHAssets 将已注册的 eBPF Agent 主机批量导入为 SSH 资产（跳过已存在的 agent_id 或同 host:22）
func (s *Store) ImportAgentsAsSSHAssets(createdBy string) (added int, skipped int, err error) {
	var agents []Agent
	if err := s.db.Order("id ASC").Find(&agents).Error; err != nil {
		return 0, 0, err
	}
	for _, ag := range agents {
		host := strings.TrimSpace(ag.IP)
		if host == "" {
			host = strings.TrimSpace(ag.Hostname)
		}
		if host == "" {
			skipped++
			continue
		}
		var cnt int64
		_ = s.db.Model(&SSHAsset{}).
			Where("agent_id = ? OR (host = ? AND port = 22)", ag.AgentID, host).
			Count(&cnt).Error
		if cnt > 0 {
			skipped++
			continue
		}
		name := ag.Hostname
		if name == "" {
			name = host
		}
		grp := ag.GroupName
		if grp == "" {
			grp = "default"
		}
		asset := &SSHAsset{
			Name:           name,
			Host:           host,
			Port:           22,
			GroupName:      grp,
			AgentID:        ag.AgentID,
			Username:       "root",
			AuthType:       SSHAuthManual,
			UseAgentTunnel: true,
			AllowViewer:    false,
			BlockDangerous: true,
			Description:    fmt.Sprintf("从已接入 Agent (%s) 导入 · %s", ag.AgentID, ag.OSInfo),
			Tags:           "agent-imported",
			CreatedBy:      createdBy,
		}
		if createErr := s.CreateSSHAsset(asset); createErr != nil {
			skipped++
			continue
		}
		added++
	}
	return added, skipped, nil
}

// ==================== SSH 审计会话与命令记录 ====================

func (s *Store) CreateSSHSession(sess *SSHSession) error {
	return s.db.Create(sess).Error
}

func (s *Store) UpdateSSHSession(uid string, updates map[string]any) error {
	updates["updated_at"] = time.Now()
	return s.db.Model(&SSHSession{}).Where("session_uid = ?", uid).Updates(updates).Error
}

func (s *Store) GetSSHSessionByID(id uint) (*SSHSession, error) {
	var sess SSHSession
	if err := s.db.First(&sess, id).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return &sess, nil
}

func (s *Store) GetSSHSessionByUID(uid string) (*SSHSession, error) {
	var sess SSHSession
	if err := s.db.Where("session_uid = ?", uid).First(&sess).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return &sess, nil
}

func (s *Store) ListSSHSessions(q SSHSessionQuery) ([]SSHSession, int64, error) {
	page, pageSize := normalizePagination(q.Page, q.PageSize)
	db := s.db.Model(&SSHSession{})
	if kw := strings.TrimSpace(q.Q); kw != "" {
		like := "%" + kw + "%"
		db = db.Where("asset_name LIKE ? OR host LIKE ? OR remote_user LIKE ? OR web_username LIKE ? OR session_uid LIKE ?", like, like, like, like, like)
	}
	if h := strings.TrimSpace(q.Host); h != "" {
		db = db.Where("host LIKE ? OR asset_name LIKE ?", "%"+h+"%", "%"+h+"%")
	}
	if u := strings.TrimSpace(q.WebUsername); u != "" {
		db = db.Where("web_username = ?", u)
	}
	if ru := strings.TrimSpace(q.RemoteUser); ru != "" {
		db = db.Where("remote_user = ?", ru)
	}
	if st := strings.TrimSpace(q.Status); st != "" {
		db = db.Where("status = ?", st)
	}
	if q.HasDanger {
		db = db.Where("danger_count > 0")
	}
	if q.From != nil {
		db = db.Where("started_at >= ?", *q.From)
	}
	if q.To != nil {
		db = db.Where("started_at <= ?", *q.To)
	}

	var total int64
	if err := db.Count(&total).Error; err != nil {
		return nil, 0, err
	}
	var items []SSHSession
	if err := db.Order("started_at DESC, id DESC").
		Offset((page - 1) * pageSize).
		Limit(pageSize).
		Find(&items).Error; err != nil {
		return nil, 0, err
	}
	return items, total, nil
}

func (s *Store) DeleteSSHSession(id uint) (*SSHSession, error) {
	sess, err := s.GetSSHSessionByID(id)
	if err != nil {
		return nil, err
	}
	_ = s.db.Where("session_id = ?", id).Delete(&SSHCommandLog{}).Error
	s.DeleteRecordingIndex(RecordingTypeSSH, id)
	if err := s.db.Delete(&SSHSession{}, id).Error; err != nil {
		return nil, err
	}
	return sess, nil
}

func (s *Store) CreateSSHCommandLog(cmd *SSHCommandLog) error {
	if err := s.db.Create(cmd).Error; err != nil {
		return err
	}
	updates := map[string]any{
		"command_count": gorm.Expr("command_count + 1"),
		"updated_at":    time.Now(),
	}
	if cmd.RiskLevel != SSHRiskNormal && cmd.RiskLevel != "" {
		updates["danger_count"] = gorm.Expr("danger_count + 1")
	}
	_ = s.db.Model(&SSHSession{}).Where("id = ?", cmd.SessionID).Updates(updates).Error
	return nil
}

func (s *Store) ListSSHCommandsBySession(sessionID uint) ([]SSHCommandLog, error) {
	var items []SSHCommandLog
	if err := s.db.Where("session_id = ?", sessionID).Order("id ASC").Limit(2000).Find(&items).Error; err != nil {
		return nil, err
	}
	return items, nil
}

func (s *Store) ListSSHCommands(q SSHCommandQuery) ([]SSHCommandLog, int64, error) {
	page, pageSize := normalizePagination(q.Page, q.PageSize)
	db := s.db.Model(&SSHCommandLog{})
	if kw := strings.TrimSpace(q.Q); kw != "" {
		db = s.applyFullTextFilter(db, ftsSpecSSHCommands, kw)
	}
	if q.SessionID != nil {
		db = db.Where("session_id = ?", *q.SessionID)
	}
	if h := strings.TrimSpace(q.Host); h != "" {
		db = db.Where("host LIKE ? OR asset_name LIKE ?", "%"+h+"%", "%"+h+"%")
	}
	if u := strings.TrimSpace(q.WebUsername); u != "" {
		db = db.Where("web_username = ?", u)
	}
	if rl := strings.TrimSpace(q.RiskLevel); rl != "" {
		db = db.Where("risk_level = ?", strings.ToUpper(rl))
	}
	if act := strings.TrimSpace(q.Action); act != "" {
		db = db.Where("action = ?", strings.ToUpper(act))
	}
	if q.From != nil {
		db = db.Where("executed_at >= ?", *q.From)
	}
	if q.To != nil {
		db = db.Where("executed_at <= ?", *q.To)
	}

	var total int64
	if err := db.Count(&total).Error; err != nil {
		return nil, 0, err
	}
	var items []SSHCommandLog
	if err := db.Order("executed_at DESC, id DESC").
		Offset((page - 1) * pageSize).
		Limit(pageSize).
		Find(&items).Error; err != nil {
		return nil, 0, err
	}
	return items, total, nil
}

func (s *Store) GetSSHStats() (*SSHStats, error) {
	var st SSHStats
	_ = s.db.Model(&SSHAsset{}).Count(&st.TotalAssets).Error
	_ = s.db.Model(&SSHSession{}).Count(&st.TotalSessions).Error
	_ = s.db.Model(&SSHSession{}).Where("status = ?", SSHSessionActive).Count(&st.ActiveSessions).Error
	_ = s.db.Model(&SSHCommandLog{}).Count(&st.TotalCommands).Error
	_ = s.db.Model(&SSHCommandLog{}).Where("risk_level != ?", SSHRiskNormal).Count(&st.DangerCommands).Error
	_ = s.db.Model(&SSHCommandLog{}).Where("action = ?", SSHCmdActionBlock).Count(&st.BlockedCmds).Error
	_ = s.db.Model(&SSHFileLog{}).Count(&st.FileOpsCount).Error
	return &st, nil
}

// ==================== SSH 网关持久化 Host Key 与水印配置 ====================

// GetOrCreateSSHGatewayHostKey 返回原生 :2222 SSH 网关持久化的 Ed25519 私钥 PEM，避免重启后客户端报 HostKey 变更警告
func (s *Store) GetOrCreateSSHGatewayHostKey() ([]byte, error) {
	var setting SystemSetting
	if err := s.db.First(&setting, "`key` = ?", "ssh_gateway_host_key").Error; err == nil && strings.Contains(setting.Value, "BEGIN PRIVATE KEY") {
		return []byte(setting.Value), nil
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
	setting = SystemSetting{Key: "ssh_gateway_host_key", Value: string(pemBytes), UpdatedAt: time.Now()}
	if err := s.db.Save(&setting).Error; err != nil {
		return nil, err
	}
	return pemBytes, nil
}

func (s *Store) GetSSHSettings() SSHSettings {
	def := SSHSettings{
		WatermarkEnabled: true,
		WatermarkText:    "OpAudit",
	}
	var setting SystemSetting
	if err := s.db.First(&setting, "`key` = ?", "ssh_settings").Error; err != nil {
		return def
	}
	var parsed SSHSettings
	if err := json.Unmarshal([]byte(setting.Value), &parsed); err != nil {
		return def
	}
	return parsed
}

func (s *Store) SaveSSHSettings(cfg SSHSettings) error {
	raw, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	return s.db.Save(&SystemSetting{
		Key:       "ssh_settings",
		Value:     string(raw),
		UpdatedAt: time.Now(),
	}).Error
}

// ==================== SFTP 文件传输审计日志 ====================

func (s *Store) CreateSSHFileLog(logRec *SSHFileLog) error {
	if logRec.OccurredAt.IsZero() {
		logRec.OccurredAt = time.Now()
	}
	return s.db.Create(logRec).Error
}

func (s *Store) ListSSHFileLogs(q SSHFileQuery) ([]SSHFileLog, int64, error) {
	page, pageSize := normalizePagination(q.Page, q.PageSize)
	db := s.db.Model(&SSHFileLog{})
	if kw := strings.TrimSpace(q.Q); kw != "" {
		like := "%" + kw + "%"
		db = db.Where("path LIKE ? OR target_path LIKE ? OR asset_name LIKE ? OR host LIKE ? OR web_username LIKE ?", like, like, like, like, like)
	}
	if q.SessionID != nil {
		db = db.Where("session_id = ?", *q.SessionID)
	}
	if u := strings.TrimSpace(q.WebUsername); u != "" {
		db = db.Where("web_username = ?", u)
	}
	if act := strings.TrimSpace(q.Action); act != "" {
		db = db.Where("action = ?", strings.ToUpper(act))
	}
	if st := strings.TrimSpace(q.Status); st != "" {
		db = db.Where("status = ?", strings.ToLower(st))
	}

	var total int64
	if err := db.Count(&total).Error; err != nil {
		return nil, 0, err
	}
	var items []SSHFileLog
	if err := db.Order("occurred_at DESC, id DESC").
		Offset((page - 1) * pageSize).
		Limit(pageSize).
		Find(&items).Error; err != nil {
		return nil, 0, err
	}
	return items, total, nil
}

// ==================== 告警通知渠道 (飞书/钉钉/企微/Webhook) ====================

func fillNotifyFlags(c *NotifyChannel) {
	c.HasSecret = strings.TrimSpace(c.Secret) != ""
}

func (s *Store) ListNotifyChannels() ([]NotifyChannel, error) {
	var items []NotifyChannel
	if err := s.db.Order("id DESC").Find(&items).Error; err != nil {
		return nil, err
	}
	for i := range items {
		fillNotifyFlags(&items[i])
	}
	return items, nil
}

func (s *Store) ListEnabledNotifyChannels() ([]NotifyChannel, error) {
	var items []NotifyChannel
	if err := s.db.Where("enabled = ?", true).Order("id ASC").Find(&items).Error; err != nil {
		return nil, err
	}
	for i := range items {
		fillNotifyFlags(&items[i])
	}
	return items, nil
}

func (s *Store) GetNotifyChannelByID(id uint) (*NotifyChannel, error) {
	var ch NotifyChannel
	if err := s.db.First(&ch, id).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	fillNotifyFlags(&ch)
	return &ch, nil
}

func (s *Store) CreateNotifyChannel(ch *NotifyChannel) error {
	if strings.TrimSpace(ch.MinSeverity) == "" {
		ch.MinSeverity = "HIGH"
	}
	if strings.TrimSpace(ch.EventTypes) == "" {
		ch.EventTypes = "BLOCKED,ALERT"
	}
	if err := s.db.Create(ch).Error; err != nil {
		return err
	}
	fillNotifyFlags(ch)
	return nil
}

func (s *Store) UpdateNotifyChannel(id uint, updates map[string]any) (*NotifyChannel, error) {
	if _, err := s.GetNotifyChannelByID(id); err != nil {
		return nil, err
	}
	updates["updated_at"] = time.Now()
	if err := s.db.Model(&NotifyChannel{}).Where("id = ?", id).Updates(updates).Error; err != nil {
		return nil, err
	}
	return s.GetNotifyChannelByID(id)
}

func (s *Store) DeleteNotifyChannel(id uint) error {
	res := s.db.Delete(&NotifyChannel{}, id)
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) RecordNotifySendResult(id uint, status, errMsg string) {
	now := time.Now()
	_ = s.db.Model(&NotifyChannel{}).Where("id = ?", id).Updates(map[string]any{
		"last_status":  status,
		"last_error":   errMsg,
		"last_sent_at": now,
		"updated_at":   now,
	}).Error
}
