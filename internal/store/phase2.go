package store

import (
	"encoding/json"
	"errors"
	"strings"
	"time"

	"gorm.io/gorm"
)

// ==================== 1. 用户组管理 ====================

func (s *Store) ListUserGroups() ([]UserGroup, error) {
	var groups []UserGroup
	if err := s.db.Order("id ASC").Find(&groups).Error; err != nil {
		return nil, err
	}
	var members []UserGroupMember
	_ = s.db.Find(&members).Error
	byGroup := make(map[uint][]uint)
	for _, m := range members {
		byGroup[m.GroupID] = append(byGroup[m.GroupID], m.UserID)
	}
	for i := range groups {
		ids := byGroup[groups[i].ID]
		groups[i].MemberIDs = ids
		groups[i].MemberCount = int64(len(ids))
	}
	return groups, nil
}

func (s *Store) CreateUserGroup(name, desc, createdBy string, memberIDs []uint) (*UserGroup, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, errors.New("用户组名称不能为空")
	}
	var cnt int64
	if err := s.db.Model(&UserGroup{}).Where("name = ?", name).Count(&cnt).Error; err != nil {
		return nil, err
	}
	if cnt > 0 {
		return nil, errors.New("用户组名称已存在")
	}
	g := &UserGroup{
		Name:        name,
		Description: strings.TrimSpace(desc),
		CreatedBy:   createdBy,
	}
	err := s.db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Create(g).Error; err != nil {
			return err
		}
		seen := make(map[uint]bool)
		for _, uid := range memberIDs {
			if uid == 0 || seen[uid] {
				continue
			}
			seen[uid] = true
			if err := tx.Create(&UserGroupMember{GroupID: g.ID, UserID: uid}).Error; err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	g.MemberIDs = memberIDs
	g.MemberCount = int64(len(memberIDs))
	return g, nil
}

func (s *Store) UpdateUserGroup(id uint, name, desc string, memberIDs []uint) (*UserGroup, error) {
	var g UserGroup
	if err := s.db.First(&g, id).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if n := strings.TrimSpace(name); n != "" {
		g.Name = n
	}
	g.Description = strings.TrimSpace(desc)
	err := s.db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Save(&g).Error; err != nil {
			return err
		}
		if memberIDs != nil {
			if err := tx.Where("group_id = ?", id).Delete(&UserGroupMember{}).Error; err != nil {
				return err
			}
			seen := make(map[uint]bool)
			for _, uid := range memberIDs {
				if uid == 0 || seen[uid] {
					continue
				}
				seen[uid] = true
				if err := tx.Create(&UserGroupMember{GroupID: id, UserID: uid}).Error; err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if memberIDs != nil {
		g.MemberIDs = memberIDs
		g.MemberCount = int64(len(memberIDs))
	}
	return &g, nil
}

func (s *Store) DeleteUserGroup(id uint) error {
	return s.db.Transaction(func(tx *gorm.DB) error {
		_ = tx.Where("group_id = ?", id).Delete(&UserGroupMember{}).Error
		_ = tx.Where("user_group_id = ?", id).Delete(&AccessPolicy{}).Error
		res := tx.Delete(&UserGroup{}, id)
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 0 {
			return ErrNotFound
		}
		return nil
	})
}

func (s *Store) ListUserGroupIDsForUser(userID uint) []uint {
	var ids []uint
	_ = s.db.Model(&UserGroupMember{}).Where("user_id = ?", userID).Pluck("group_id", &ids).Error
	return ids
}

// SyncUserGroupsByNames 将外部 IdP (Okta / Entra ID / Auth0 / Keycloak) 声明的用户组同步到平台 RBAC 用户组（幂等追加，不误删手动分配组）
func (s *Store) SyncUserGroupsByNames(userID uint, names []string) error {
	if userID == 0 || len(names) == 0 {
		return nil
	}
	clean := make([]string, 0, len(names))
	seen := make(map[string]bool)
	for _, raw := range names {
		n := strings.TrimSpace(raw)
		if n == "" {
			continue
		}
		if len(n) > 64 {
			n = n[:64]
		}
		key := strings.ToLower(n)
		if seen[key] {
			continue
		}
		seen[key] = true
		clean = append(clean, n)
		if len(clean) >= 50 {
			break
		}
	}
	if len(clean) == 0 {
		return nil
	}

	return s.db.Transaction(func(tx *gorm.DB) error {
		for _, gName := range clean {
			var grp UserGroup
			err := tx.Where("name = ?", gName).First(&grp).Error
			if errors.Is(err, gorm.ErrRecordNotFound) {
				grp = UserGroup{
					Name:        gName,
					Description: "OIDC auto-synced group",
					CreatedBy:   "oidc-sync",
				}
				if cErr := tx.Create(&grp).Error; cErr != nil {
					return cErr
				}
			} else if err != nil {
				return err
			}

			var cnt int64
			if err := tx.Model(&UserGroupMember{}).Where("group_id = ? AND user_id = ?", grp.ID, userID).Count(&cnt).Error; err != nil {
				return err
			}
			if cnt == 0 {
				if err := tx.Create(&UserGroupMember{GroupID: grp.ID, UserID: userID}).Error; err != nil {
					return err
				}
			}
		}
		return nil
	})
}

// ==================== 2. 细粒度资产访问授权规则 (RBAC) ====================

func (s *Store) ListAccessPolicies() ([]AccessPolicy, error) {
	var items []AccessPolicy
	if err := s.db.Order("id DESC").Find(&items).Error; err != nil {
		return nil, err
	}
	userNames := make(map[uint]string)
	var users []User
	_ = s.db.Select("id, username").Find(&users).Error
	for _, u := range users {
		userNames[u.ID] = u.Username
	}
	groupNames := make(map[uint]string)
	var groups []UserGroup
	_ = s.db.Select("id, name").Find(&groups).Error
	for _, g := range groups {
		groupNames[g.ID] = g.Name
	}
	assetNames := make(map[uint]string)
	var assets []SSHAsset
	_ = s.db.Select("id, name").Find(&assets).Error
	for _, a := range assets {
		assetNames[a.ID] = a.Name
	}
	now := time.Now()
	for i := range items {
		p := &items[i]
		if p.UserID != nil {
			p.Username = userNames[*p.UserID]
		}
		if p.UserGroupID != nil {
			p.UserGroupName = groupNames[*p.UserGroupID]
		}
		if p.AssetID != nil {
			p.AssetName = assetNames[*p.AssetID]
		}
		p.ActiveNow = isPolicyActiveAt(p, now)
	}
	return items, nil
}

func isPolicyActiveAt(p *AccessPolicy, now time.Time) bool {
	if p == nil || !p.Enabled {
		return false
	}
	if p.StartsAt != nil && now.Before(*p.StartsAt) {
		return false
	}
	if p.ExpiresAt != nil && !now.Before(*p.ExpiresAt) {
		return false
	}
	return true
}

func (s *Store) CreateAccessPolicy(p *AccessPolicy) error {
	p.Name = strings.TrimSpace(p.Name)
	p.AssetGroup = strings.TrimSpace(p.AssetGroup)
	if p.Name == "" {
		return errors.New("授权规则名称不能为空")
	}
	if p.UserID == nil && p.UserGroupID == nil {
		return errors.New("必须指定授权对象（用户或用户组）")
	}
	if p.AssetID == nil && p.AssetGroup == "" {
		return errors.New("必须指定授权目标（具体资产或资产分组）")
	}
	if p.StartsAt != nil && p.ExpiresAt != nil && !p.ExpiresAt.After(*p.StartsAt) {
		return errors.New("过期时间必须晚于生效时间")
	}
	return s.db.Select("*").Create(p).Error
}

func (s *Store) UpdateAccessPolicy(id uint, updates map[string]any) (*AccessPolicy, error) {
	var existing AccessPolicy
	if err := s.db.First(&existing, id).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	updates["updated_at"] = time.Now()
	if err := s.db.Model(&AccessPolicy{}).Where("id = ?", id).Updates(updates).Error; err != nil {
		return nil, err
	}
	var updated AccessPolicy
	if err := s.db.First(&updated, id).Error; err != nil {
		return nil, err
	}
	updated.ActiveNow = isPolicyActiveAt(&updated, time.Now())
	return &updated, nil
}

func (s *Store) DeleteAccessPolicy(id uint) error {
	res := s.db.Delete(&AccessPolicy{}, id)
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return ErrNotFound
	}
	return nil
}

// EvaluateAssetAccess 综合评估用户对指定 SSH 资产的有效权限（支持用户组、资产组、时间有效期与 SFTP 动作细分）
func (s *Store) EvaluateAssetAccess(userID uint, role string, asset *SSHAsset) EffectiveAssetPerms {
	if asset == nil {
		return EffectiveAssetPerms{}
	}
	if role == RoleAdmin {
		return EffectiveAssetPerms{
			Allowed:           true,
			AllowSSH:          true,
			AllowSFTPUpload:   true,
			AllowSFTPDownload: true,
			AllowSFTPDelete:   true,
			ForceBlockDanger:  asset.BlockDangerous,
		}
	}

	var perms EffectiveAssetPerms
	if asset.AllowViewer {
		// 兼容旧版资产级「允许普通用户登录」开关：默认允许 SSH + SFTP 上传下载，但不默认开放 SFTP 删除
		perms.Allowed = true
		perms.AllowSSH = true
		perms.AllowSFTPUpload = true
		perms.AllowSFTPDownload = true
		perms.ForceBlockDanger = asset.BlockDangerous
	}

	groupIDs := s.ListUserGroupIDsForUser(userID)
	tx := s.db.Where("enabled = ?", true)
	if len(groupIDs) > 0 {
		tx = tx.Where("user_id = ? OR user_group_id IN ?", userID, groupIDs)
	} else {
		tx = tx.Where("user_id = ?", userID)
	}
	var policies []AccessPolicy
	if err := tx.Find(&policies).Error; err != nil {
		return perms
	}

	now := time.Now()
	anyMatched := false
	for i := range policies {
		p := &policies[i]
		if !isPolicyActiveAt(p, now) {
			continue
		}
		targetMatch := false
		if p.AssetID != nil && *p.AssetID == asset.ID {
			targetMatch = true
		} else if p.AssetGroup == "*" || (p.AssetGroup != "" && p.AssetGroup == asset.GroupName) {
			targetMatch = true
		}
		if !targetMatch {
			continue
		}
		anyMatched = true
		if p.AllowSSH {
			perms.Allowed = true
			perms.AllowSSH = true
		}
		if p.AllowSFTPUpload {
			perms.AllowSFTPUpload = true
		}
		if p.AllowSFTPDownload {
			perms.AllowSFTPDownload = true
		}
		if p.AllowSFTPDelete {
			perms.AllowSFTPDelete = true
		}
		if p.ForceBlockDanger {
			perms.ForceBlockDanger = true
		}
	}
	if anyMatched && asset.BlockDangerous {
		perms.ForceBlockDanger = true
	}
	return perms
}

// ListAccessibleSSHAssets 返回对当前用户可见并已授权的 SSH 资产清单（含计算后的 EffectivePerms）
func (s *Store) ListAccessibleSSHAssets(userID uint, role string, q SSHAssetQuery) ([]SSHAsset, []string, error) {
	all, _, err := s.ListSSHAssets(q, true)
	if err != nil {
		return nil, nil, err
	}
	out := make([]SSHAsset, 0, len(all))
	groupSet := make(map[string]struct{})
	for i := range all {
		p := s.EvaluateAssetAccess(userID, role, &all[i])
		if !p.Allowed || !p.AllowSSH {
			continue
		}
		cp := p
		all[i].EffectivePerms = &cp
		out = append(out, all[i])
		if all[i].GroupName != "" {
			groupSet[all[i].GroupName] = struct{}{}
		}
	}
	groups := make([]string, 0, len(groupSet))
	for g := range groupSet {
		groups = append(groups, g)
	}
	return out, groups, nil
}

// ==================== 3. 个人 SSH 公钥管理 (:2222 网关免密登录) ====================

func (s *Store) ListUserSSHKeys(userID uint, allUsers bool) ([]UserSSHKey, error) {
	tx := s.db.Order("id DESC")
	if !allUsers {
		tx = tx.Where("user_id = ?", userID)
	}
	var keys []UserSSHKey
	if err := tx.Find(&keys).Error; err != nil {
		return nil, err
	}
	if len(keys) > 0 {
		var users []User
		_ = s.db.Select("id, username").Find(&users).Error
		uMap := make(map[uint]string, len(users))
		for _, u := range users {
			uMap[u.ID] = u.Username
		}
		for i := range keys {
			keys[i].Username = uMap[keys[i].UserID]
		}
	}
	return keys, nil
}

func (s *Store) CreateUserSSHKey(k *UserSSHKey) error {
	var cnt int64
	if err := s.db.Model(&UserSSHKey{}).Where("fingerprint = ?", k.Fingerprint).Count(&cnt).Error; err != nil {
		return err
	}
	if cnt > 0 {
		return errors.New("该 SSH 公钥指纹已存在，请勿重复绑定")
	}
	return s.db.Create(k).Error
}

func (s *Store) DeleteUserSSHKey(id uint, actorUserID uint, isAdmin bool) error {
	var k UserSSHKey
	if err := s.db.First(&k, id).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return ErrNotFound
		}
		return err
	}
	if !isAdmin && k.UserID != actorUserID {
		return errors.New("无权删除其他用户的 SSH 公钥")
	}
	return s.db.Delete(&k).Error
}

func (s *Store) MatchUserSSHKey(userID uint, fingerprint string) (*UserSSHKey, error) {
	var k UserSSHKey
	err := s.db.Where("user_id = ? AND fingerprint = ?", userID, fingerprint).First(&k).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	now := time.Now()
	_ = s.db.Model(&UserSSHKey{}).Where("id = ?", k.ID).Update("last_used_at", &now).Error
	k.LastUsedAt = &now
	return &k, nil
}

// ==================== 4. MFA 与外部身份源 (LDAP / OIDC) 持久化 ====================

func (s *Store) UpdateUserMFA(userID uint, enabled bool, secretEnc, recoveryHashesJSON string) error {
	return s.db.Model(&User{}).Where("id = ?", userID).Updates(map[string]any{
		"mfa_enabled":         enabled,
		"mfa_secret_enc":      secretEnc,
		"mfa_recovery_hashes": recoveryHashesJSON,
		"last_totp_step":      int64(0),
		"updated_at":          time.Now(),
	}).Error
}

func (s *Store) UpdateUserLastTOTPStep(userID uint, step int64) error {
	return s.db.Model(&User{}).Where("id = ?", userID).Update("last_totp_step", step).Error
}

func (s *Store) UpdateUserRecoveryHashes(userID uint, hashesJSON string) error {
	return s.db.Model(&User{}).Where("id = ?", userID).Update("mfa_recovery_hashes", hashesJSON).Error
}

// UpsertExternalUser LDAP / OIDC 登录成功后自动同步/创建本地账号（随机高熵占位密码防止本地弱口令登录）
func (s *Store) UpsertExternalUser(username, displayName, role, authSource string) (*User, error) {
	username = strings.TrimSpace(username)
	if username == "" {
		return nil, errors.New("empty external username")
	}
	if role != RoleAdmin && role != RoleViewer {
		role = RoleViewer
	}
	if strings.TrimSpace(displayName) == "" {
		displayName = username
	}
	existing, err := s.GetUserByUsername(username)
	if err == nil && existing != nil {
		if !existing.Enabled {
			return nil, errors.New("账号已被管理员禁用")
		}
		updates := map[string]any{
			"display_name": displayName,
			"updated_at":   time.Now(),
		}
		if existing.AuthSource == authSource {
			updates["role"] = role
		}
		_ = s.db.Model(&User{}).Where("id = ?", existing.ID).Updates(updates).Error
		return s.GetUserByID(existing.ID)
	}
	rndPass, _ := RandomHex(24)
	hash, err := HashPassword(rndPass)
	if err != nil {
		return nil, err
	}
	u := &User{
		Username:     username,
		DisplayName:  displayName,
		PasswordHash: hash,
		Role:         role,
		AuthSource:   authSource,
		Enabled:      true,
	}
	if err := s.db.Create(u).Error; err != nil {
		return nil, err
	}
	return u, nil
}

func (s *Store) GetAuthSecuritySettings() AuthSecuritySettings {
	def := AuthSecuritySettings{
		LDAP: LDAPConfig{
			UserFilter:  "(uid=%s)",
			DisplayAttr: "cn",
		},
		OIDC: OIDCConfig{
			ProviderName:  "企业 SSO (OIDC)",
			Scopes:        "openid profile email",
			UsernameClaim: "preferred_username",
			DisplayClaim:  "name",
		},
	}
	var setting SystemSetting
	if err := s.db.First(&setting, "`key` = ?", "auth_security_settings").Error; err != nil {
		return def
	}
	var parsed AuthSecuritySettings
	if err := json.Unmarshal([]byte(setting.Value), &parsed); err != nil {
		return def
	}
	if parsed.LDAP.UserFilter == "" {
		parsed.LDAP.UserFilter = "(uid=%s)"
	}
	if parsed.LDAP.DisplayAttr == "" {
		parsed.LDAP.DisplayAttr = "cn"
	}
	if parsed.OIDC.Scopes == "" {
		parsed.OIDC.Scopes = "openid profile email"
	}
	if parsed.OIDC.UsernameClaim == "" {
		parsed.OIDC.UsernameClaim = "preferred_username"
	}
	if parsed.OIDC.DisplayClaim == "" {
		parsed.OIDC.DisplayClaim = "name"
	}
	parsed.LDAP.HasBindPassword = parsed.LDAP.BindPasswordEnc != ""
	parsed.OIDC.HasClientSecret = parsed.OIDC.ClientSecretEnc != ""
	return parsed
}

func (s *Store) SaveAuthSecuritySettings(cfg AuthSecuritySettings) error {
	raw, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	return s.db.Save(&SystemSetting{
		Key:       "auth_security_settings",
		Value:     string(raw),
		UpdatedAt: time.Now(),
	}).Error
}
