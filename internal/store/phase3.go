package store

import (
	"errors"
	"strings"
	"time"

	"gorm.io/gorm"
)

// ==================== 1. 数据库资产与 SQL 审计日志 ====================

func (s *Store) ListDBAssets(isAdmin bool) ([]DBAsset, error) {
	tx := s.db.Order("group_name ASC, id DESC")
	if !isAdmin {
		tx = tx.Where("allow_viewer = ?", true)
	}
	var items []DBAsset
	if err := tx.Find(&items).Error; err != nil {
		return nil, err
	}
	for i := range items {
		items[i].HasPassword = items[i].EncryptedPassword != ""
	}
	return items, nil
}

func (s *Store) GetDBAssetByID(id uint) (*DBAsset, error) {
	var a DBAsset
	err := s.db.First(&a, id).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	a.HasPassword = a.EncryptedPassword != ""
	return &a, nil
}

func (s *Store) CreateDBAsset(a *DBAsset) error {
	if err := s.db.Select("*").Create(a).Error; err != nil {
		return err
	}
	a.HasPassword = a.EncryptedPassword != ""
	return nil
}

func (s *Store) UpdateDBAsset(id uint, updates map[string]any) (*DBAsset, error) {
	if _, err := s.GetDBAssetByID(id); err != nil {
		return nil, err
	}
	updates["updated_at"] = time.Now()
	if err := s.db.Model(&DBAsset{}).Where("id = ?", id).Updates(updates).Error; err != nil {
		return nil, err
	}
	return s.GetDBAssetByID(id)
}

func (s *Store) DeleteDBAsset(id uint) error {
	res := s.db.Delete(&DBAsset{}, id)
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) CreateDBAuditLog(l *DBAuditLog) error {
	if l.ExecutedAt.IsZero() {
		l.ExecutedAt = time.Now()
	}
	return s.db.Create(l).Error
}

func (s *Store) ListDBAuditLogs(q DBAuditQuery) ([]DBAuditLog, int64, error) {
	page, pageSize := normalizePagination(q.Page, q.PageSize)
	tx := s.db.Model(&DBAuditLog{})
	if kw := strings.TrimSpace(q.Q); kw != "" {
		tx = s.applyFullTextFilter(tx, ftsSpecDBAuditLogs, kw)
	}
	if q.AssetID != nil && *q.AssetID > 0 {
		tx = tx.Where("asset_id = ?", *q.AssetID)
	}
	if e := strings.TrimSpace(q.Engine); e != "" {
		tx = tx.Where("engine = ?", strings.ToLower(e))
	}
	if a := strings.TrimSpace(q.Action); a != "" {
		tx = tx.Where("action = ?", strings.ToUpper(a))
	}
	if st := strings.TrimSpace(q.Status); st != "" {
		tx = tx.Where("status = ?", strings.ToLower(st))
	}
	if u := strings.TrimSpace(q.WebUsername); u != "" {
		tx = tx.Where("web_username = ?", u)
	}
	var total int64
	if err := tx.Count(&total).Error; err != nil {
		return nil, 0, err
	}
	var items []DBAuditLog
	err := tx.Order("executed_at DESC, id DESC").Offset((page - 1) * pageSize).Limit(pageSize).Find(&items).Error
	return items, total, err
}

// ==================== 2. Kubernetes 集群资产 ====================

func (s *Store) ListK8sClusters(isAdmin bool) ([]K8sCluster, error) {
	tx := s.db.Order("id DESC")
	if !isAdmin {
		tx = tx.Where("allow_viewer = ?", true)
	}
	var items []K8sCluster
	if err := tx.Find(&items).Error; err != nil {
		return nil, err
	}
	for i := range items {
		items[i].HasKubeconfig = items[i].EncryptedKubeconfig != ""
	}
	return items, nil
}

func (s *Store) GetK8sClusterByID(id uint) (*K8sCluster, error) {
	var c K8sCluster
	err := s.db.First(&c, id).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	c.HasKubeconfig = c.EncryptedKubeconfig != ""
	return &c, nil
}

func (s *Store) CreateK8sCluster(c *K8sCluster) error {
	if err := s.db.Select("*").Create(c).Error; err != nil {
		return err
	}
	c.HasKubeconfig = c.EncryptedKubeconfig != ""
	return nil
}

func (s *Store) DeleteK8sCluster(id uint) error {
	res := s.db.Delete(&K8sCluster{}, id)
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return ErrNotFound
	}
	return nil
}

// ==================== 3. 图形桌面资产 (RDP / VNC) 与录屏会话 ====================

func (s *Store) ListDesktopAssets(isAdmin bool) ([]DesktopAsset, error) {
	tx := s.db.Order("group_name ASC, id DESC")
	if !isAdmin {
		tx = tx.Where("allow_viewer = ?", true)
	}
	var items []DesktopAsset
	if err := tx.Find(&items).Error; err != nil {
		return nil, err
	}
	for i := range items {
		items[i].HasPassword = items[i].EncryptedPassword != ""
	}
	return items, nil
}

func (s *Store) GetDesktopAssetByID(id uint) (*DesktopAsset, error) {
	var a DesktopAsset
	err := s.db.First(&a, id).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	a.HasPassword = a.EncryptedPassword != ""
	return &a, nil
}

func (s *Store) CreateDesktopAsset(a *DesktopAsset) error {
	if err := s.db.Select("*").Create(a).Error; err != nil {
		return err
	}
	a.HasPassword = a.EncryptedPassword != ""
	return nil
}

func (s *Store) DeleteDesktopAsset(id uint) error {
	res := s.db.Delete(&DesktopAsset{}, id)
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) CreateDesktopSession(sess *DesktopSession) error {
	if sess.StartedAt.IsZero() {
		sess.StartedAt = time.Now()
	}
	return s.db.Create(sess).Error
}

func (s *Store) UpdateDesktopSession(uid string, updates map[string]any) error {
	return s.db.Model(&DesktopSession{}).Where("session_uid = ?", uid).Updates(updates).Error
}

func (s *Store) ListDesktopSessions(limit int) ([]DesktopSession, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	var items []DesktopSession
	err := s.db.Order("started_at DESC, id DESC").Limit(limit).Find(&items).Error
	return items, err
}

func (s *Store) GetDesktopSessionByID(id uint) (*DesktopSession, error) {
	var sess DesktopSession
	err := s.db.First(&sess, id).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrNotFound
	}
	return &sess, err
}

// ==================== 4. 批量运维作业与资产改密轮换日志 ====================

func (s *Store) CreateBatchJob(j *BatchJob) error {
	if j.StartedAt.IsZero() {
		j.StartedAt = time.Now()
	}
	return s.db.Create(j).Error
}

func (s *Store) UpdateBatchJob(id uint, updates map[string]any) error {
	return s.db.Model(&BatchJob{}).Where("id = ?", id).Updates(updates).Error
}

func (s *Store) CreateBatchJobResult(r *BatchJobResult) error {
	if r.ExecutedAt.IsZero() {
		r.ExecutedAt = time.Now()
	}
	return s.db.Create(r).Error
}

func (s *Store) ListBatchJobs(limit int) ([]BatchJob, error) {
	if limit <= 0 || limit > 100 {
		limit = 30
	}
	var items []BatchJob
	err := s.db.Order("started_at DESC, id DESC").Limit(limit).Find(&items).Error
	return items, err
}

func (s *Store) GetBatchJobWithResults(id uint) (*BatchJob, []BatchJobResult, error) {
	var job BatchJob
	if err := s.db.First(&job, id).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, nil, ErrNotFound
		}
		return nil, nil, err
	}
	var results []BatchJobResult
	if err := s.db.Where("job_id = ?", id).Order("id ASC").Find(&results).Error; err != nil {
		return &job, nil, err
	}
	return &job, results, nil
}

func (s *Store) CreateCredentialRotationLog(l *CredentialRotationLog) error {
	if l.ExecutedAt.IsZero() {
		l.ExecutedAt = time.Now()
	}
	return s.db.Create(l).Error
}

func (s *Store) ListCredentialRotationLogs(limit int) ([]CredentialRotationLog, error) {
	if limit <= 0 || limit > 100 {
		limit = 50
	}
	var items []CredentialRotationLog
	err := s.db.Order("executed_at DESC, id DESC").Limit(limit).Find(&items).Error
	return items, err
}
