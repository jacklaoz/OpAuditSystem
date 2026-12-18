package store

import (
	"strings"
	"time"
)

const (
	StorageBackendLocal = "local"
	StorageBackendS3    = "s3"
)

type StorageCounts struct {
	TTYLocal int64 `json:"tty_local"`
	TTYS3    int64 `json:"tty_s3"`
	SSHLocal int64 `json:"ssh_local"`
	SSHS3    int64 `json:"ssh_s3"`
}

func (s *Store) UpdateSessionStorage(id uint, backend, key string, fileSize int64) error {
	updates := map[string]any{
		"storage_backend": strings.TrimSpace(backend),
		"storage_key":     strings.TrimSpace(key),
		"updated_at":      time.Now(),
	}
	if fileSize > 0 {
		updates["file_size"] = fileSize
	}
	return s.db.Model(&TTYSession{}).Where("id = ?", id).Updates(updates).Error
}

func (s *Store) UpdateSessionStorageByUID(uid, backend, key string, fileSize int64) error {
	updates := map[string]any{
		"storage_backend": strings.TrimSpace(backend),
		"storage_key":     strings.TrimSpace(key),
		"updated_at":      time.Now(),
	}
	if fileSize > 0 {
		updates["file_size"] = fileSize
	}
	return s.db.Model(&TTYSession{}).Where("session_uid = ?", uid).Updates(updates).Error
}

func (s *Store) UpdateSSHSessionStorageByUID(uid, backend, key string, fileSize int64) error {
	updates := map[string]any{
		"storage_backend": strings.TrimSpace(backend),
		"storage_key":     strings.TrimSpace(key),
		"updated_at":      time.Now(),
	}
	if fileSize > 0 {
		updates["file_size"] = fileSize
	}
	return s.db.Model(&SSHSession{}).Where("session_uid = ?", uid).Updates(updates).Error
}

func (s *Store) ListLocalSessionsForArchival(limit int) ([]TTYSession, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	var list []TTYSession
	err := s.db.Where("(storage_backend = '' OR storage_backend = ?) AND status = ? AND file_path <> ''",
		StorageBackendLocal, SessionStatusArchived).
		Order("id ASC").Limit(limit).Find(&list).Error
	return list, err
}

func (s *Store) ListLocalSSHSessionsForArchival(limit int) ([]SSHSession, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	var list []SSHSession
	err := s.db.Where("(storage_backend = '' OR storage_backend = ?) AND status IN ? AND file_path <> ''",
		StorageBackendLocal, []string{SSHSessionClosed, SSHSessionKicked}).
		Order("id ASC").Limit(limit).Find(&list).Error
	return list, err
}

func (s *Store) GetStorageCounts() StorageCounts {
	var c StorageCounts
	s.db.Model(&TTYSession{}).Where("storage_backend = ?", StorageBackendS3).Count(&c.TTYS3)
	s.db.Model(&TTYSession{}).Where("storage_backend = '' OR storage_backend = ?", StorageBackendLocal).Count(&c.TTYLocal)
	s.db.Model(&SSHSession{}).Where("storage_backend = ?", StorageBackendS3).Count(&c.SSHS3)
	s.db.Model(&SSHSession{}).Where("storage_backend = '' OR storage_backend = ?", StorageBackendLocal).Count(&c.SSHLocal)
	return c
}
