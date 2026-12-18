package web

import (
	"context"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"op-audit/internal/storage"
	"op-audit/internal/store"

	"github.com/gin-gonic/gin"
)

func (s *Server) registerStorageRoutes(authed, admin *gin.RouterGroup) {
	authed.GET("/storage/status", s.handleGetStorageStatus)
	admin.POST("/storage/test", s.handleTestStorage)
	admin.POST("/storage/archive-pending", s.handleArchivePendingRecordings)
}

func (s *Server) handleGetStorageStatus(c *gin.Context) {
	counts := store.StorageCounts{}
	dbDriver := ""
	dbSummary := ""
	if s.opts.Store != nil {
		counts = s.opts.Store.GetStorageCounts()
		dbDriver = s.opts.Store.DBDriver()
		dbSummary = s.opts.Store.DBSummary()
	}
	c.JSON(http.StatusOK, gin.H{
		"database": gin.H{
			"driver":  dbDriver,
			"summary": dbSummary,
		},
		"storage": s.storageMgr.Summary(),
		"counts":  counts,
	})
}

func (s *Server) handleTestStorage(c *gin.Context) {
	ctx, cancel := context.WithTimeout(c.Request.Context(), 12*time.Second)
	defer cancel()

	dbOK := true
	dbErr := ""
	if s.opts.Store != nil {
		if err := s.opts.Store.Ping(ctx); err != nil {
			dbOK = false
			dbErr = err.Error()
		}
	}

	s3Enabled := s.storageMgr != nil && s.storageMgr.IsS3Enabled()
	s3OK := !s3Enabled
	s3Err := ""
	if s3Enabled {
		if err := s.storageMgr.TestConnection(ctx); err != nil {
			s3OK = false
			s3Err = err.Error()
		} else {
			s3OK = true
		}
	}

	u := currentUser(c)
	if s.opts.Store != nil && u != nil {
		stStr := "success"
		if !dbOK || !s3OK {
			stStr = "failed"
		}
		s.opts.Store.RecordOpLog(u.ID, u.Username, u.Role, "STORAGE_TEST", "storage",
			fmt.Sprintf("db_ok=%v s3_enabled=%v s3_ok=%v", dbOK, s3Enabled, s3OK), c.ClientIP(), stStr)
	}

	c.JSON(http.StatusOK, gin.H{
		"ok":         dbOK && s3OK,
		"db_ok":      dbOK,
		"db_error":   dbErr,
		"s3_enabled": s3Enabled,
		"s3_ok":      s3OK,
		"s3_error":   s3Err,
	})
}

// handleArchivePendingRecordings 管理员一键将历史本地磁盘录像补齐归档至 S3/MinIO
func (s *Server) handleArchivePendingRecordings(c *gin.Context) {
	if s.storageMgr == nil || !s.storageMgr.IsS3Enabled() {
		c.JSON(http.StatusBadRequest, gin.H{"error": "当前未启用 S3/MinIO 对象存储，无法执行远端归档"})
		return
	}

	ttyQueued := 0
	sshQueued := 0

	if ttyList, err := s.opts.Store.ListLocalSessionsForArchival(200); err == nil {
		for _, sess := range ttyList {
			localPath, rErr := s.resolveRecordingFile(&sess)
			if rErr != nil {
				continue
			}
			safeAgent := sanitizePathSeg(sess.AgentID)
			monthDir := sess.StartedAt.Format("2006-01")
			if monthDir == "" || strings.HasPrefix(monthDir, "0001") {
				monthDir = time.Now().Format("2006-01")
			}
			relKey := fmt.Sprintf("tty/%s/%s/%s", safeAgent, monthDir, filepath.Base(sess.FileName))
			uid := sess.SessionUID
			id := sess.ID
			if s.storageMgr.EnqueueArchive(storage.ArchiveJob{
				ObjectKey: relKey,
				LocalPath: localPath,
				OnArchived: func(fullKey string, size int64, _ string) {
					if uid != "" {
						_ = s.opts.Store.UpdateSessionStorageByUID(uid, store.StorageBackendS3, fullKey, size)
					} else {
						_ = s.opts.Store.UpdateSessionStorage(id, store.StorageBackendS3, fullKey, size)
					}
				},
			}) {
				ttyQueued++
			}
		}
	}

	if sshList, err := s.opts.Store.ListLocalSSHSessionsForArchival(200); err == nil {
		for _, sess := range sshList {
			localPath, rErr := s.resolveSSHRecordingFile(&sess)
			if rErr != nil {
				continue
			}
			monthDir := sess.StartedAt.Format("2006-01")
			if monthDir == "" || strings.HasPrefix(monthDir, "0001") {
				monthDir = time.Now().Format("2006-01")
			}
			relKey := fmt.Sprintf("webssh/%s/%s", monthDir, filepath.Base(sess.FileName))
			uid := sess.SessionUID
			if s.storageMgr.EnqueueArchive(storage.ArchiveJob{
				ObjectKey: relKey,
				LocalPath: localPath,
				OnArchived: func(fullKey string, size int64, _ string) {
					_ = s.opts.Store.UpdateSSHSessionStorageByUID(uid, store.StorageBackendS3, fullKey, size)
				},
			}) {
				sshQueued++
			}
		}
	}

	u := currentUser(c)
	s.opts.Store.RecordOpLog(u.ID, u.Username, u.Role, "STORAGE_ARCHIVE_BACKFILL", "s3",
		fmt.Sprintf("已提交存量录像异步归档：TTY=%d, SSH=%d", ttyQueued, sshQueued), c.ClientIP(), "success")

	c.JSON(http.StatusOK, gin.H{
		"ok":         true,
		"tty_queued": ttyQueued,
		"ssh_queued": sshQueued,
	})
}
