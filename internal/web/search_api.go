package web

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"op-audit/internal/store"

	"github.com/gin-gonic/gin"
)

type indexJob struct {
	sessionType string
	sessionID   uint
}

type searchIndexer struct {
	server          *Server
	jobs            chan indexJob
	stopCh          chan struct{}
	wg              sync.WaitGroup
	backfillRunning atomic.Bool
	closeOnce       sync.Once
}

func newSearchIndexer(s *Server) *searchIndexer {
	idx := &searchIndexer{
		server: s,
		jobs:   make(chan indexJob, 512),
		stopCh: make(chan struct{}),
	}
	for i := 0; i < 2; i++ {
		idx.wg.Add(1)
		go idx.worker()
	}
	// 启动后低优先级静默补齐历史未索引录像（同时兼容本地磁盘与 S3/MinIO），不阻塞服务启动
	idx.wg.Add(1)
	go func() {
		defer idx.wg.Done()
		select {
		case <-time.After(1200 * time.Millisecond):
		case <-idx.stopCh:
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cancel()
		ttyN, sshN, chunksN, _ := idx.Backfill(ctx, false, 300)
		if ttyN+sshN > 0 {
			log.Printf("[FTS] startup backfill indexed %d tty + %d ssh recordings (%d text chunks)", ttyN, sshN, chunksN)
		}
	}()
	return idx
}

func (idx *searchIndexer) Close() {
	if idx == nil {
		return
	}
	idx.closeOnce.Do(func() {
		close(idx.stopCh)
		idx.wg.Wait()
	})
}

func (idx *searchIndexer) Enqueue(sessionType string, sessionID uint) bool {
	if idx == nil || sessionID == 0 {
		return false
	}
	select {
	case <-idx.stopCh:
		return false
	default:
	}
	select {
	case idx.jobs <- indexJob{sessionType: sessionType, sessionID: sessionID}:
		return true
	default:
		return false
	}
}

func (idx *searchIndexer) worker() {
	defer idx.wg.Done()
	for {
		select {
		case <-idx.stopCh:
			return
		case job := <-idx.jobs:
			ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
			_, _ = idx.indexOne(ctx, job.sessionType, job.sessionID)
			cancel()
		}
	}
}

func (idx *searchIndexer) indexOne(ctx context.Context, sessionType string, sessionID uint) (int, error) {
	s := idx.server
	if s == nil || s.opts.Store == nil || s.storageMgr == nil {
		return 0, nil
	}
	switch sessionType {
	case store.RecordingTypeTTY:
		sess, err := s.opts.Store.GetSession(sessionID)
		if err != nil {
			return 0, err
		}
		meta := store.MetaFromTTYSession(sess)
		rc, _, size, err := s.storageMgr.OpenStream(ctx, s.sessionRecordingCandidates(sess), sess.StorageBackend, sess.StorageKey)
		if err != nil {
			_ = s.opts.Store.ReplaceRecordingIndex(meta, nil, 0, err)
			return 0, err
		}
		defer rc.Close()
		if size > meta.FileSize {
			meta.FileSize = size
		}
		return s.opts.Store.IndexRecordingStream(meta, rc)

	case store.RecordingTypeSSH:
		sess, err := s.opts.Store.GetSSHSessionByID(sessionID)
		if err != nil {
			return 0, err
		}
		meta := store.MetaFromSSHSession(sess)
		rc, _, size, err := s.storageMgr.OpenStream(ctx, s.sshRecordingCandidates(sess), sess.StorageBackend, sess.StorageKey)
		if err != nil {
			_ = s.opts.Store.ReplaceRecordingIndex(meta, nil, 0, err)
			return 0, err
		}
		defer rc.Close()
		if size > meta.FileSize {
			meta.FileSize = size
		}
		return s.opts.Store.IndexRecordingStream(meta, rc)
	default:
		return 0, fmt.Errorf("unsupported session_type: %s", sessionType)
	}
}

func (idx *searchIndexer) Backfill(ctx context.Context, forceAll bool, limit int) (ttyIndexed, sshIndexed, chunksTotal, failed int) {
	if idx == nil || idx.server == nil || idx.server.opts.Store == nil {
		return
	}
	if !idx.backfillRunning.CompareAndSwap(false, true) {
		return
	}
	defer idx.backfillRunning.Store(false)

	if ttyList, err := idx.server.opts.Store.ListUnindexedTTYSessions(limit, forceAll); err == nil {
		for _, sess := range ttyList {
			select {
			case <-ctx.Done():
				return
			case <-idx.stopCh:
				return
			default:
			}
			n, err := idx.indexOne(ctx, store.RecordingTypeTTY, sess.ID)
			if err != nil {
				failed++
			} else {
				ttyIndexed++
				chunksTotal += n
			}
		}
	}
	if sshList, err := idx.server.opts.Store.ListUnindexedSSHSessions(limit, forceAll); err == nil {
		for _, sess := range sshList {
			select {
			case <-ctx.Done():
				return
			case <-idx.stopCh:
				return
			default:
			}
			n, err := idx.indexOne(ctx, store.RecordingTypeSSH, sess.ID)
			if err != nil {
				failed++
			} else {
				sshIndexed++
				chunksTotal += n
			}
		}
	}
	return
}

func (s *Server) enqueueRecordingIndex(sessionType string, sessionID uint) {
	if s != nil && s.indexer != nil {
		s.indexer.Enqueue(sessionType, sessionID)
	}
}

func (s *Server) registerSearchRoutes(authed, admin *gin.RouterGroup) {
	authed.GET("/search/global", s.handleGlobalSearch)
	authed.GET("/search/recordings", s.handleSearchRecordings)
	authed.GET("/search/status", s.handleSearchIndexStatus)

	admin.POST("/search/backfill", s.handleBackfillSearchIndex)
	admin.POST("/search/rebuild", s.handleRebuildSearchIndex)
}

func (s *Server) handleGlobalSearch(c *gin.Context) {
	q := store.GlobalSearchQuery{
		Q:           strings.TrimSpace(c.Query("q")),
		Scope:       strings.TrimSpace(c.DefaultQuery("scope", "all")),
		SessionType: strings.TrimSpace(c.Query("session_type")),
		Protocol:    strings.TrimSpace(c.Query("protocol")),
		Host:        strings.TrimSpace(c.Query("host")),
		Username:    strings.TrimSpace(c.Query("username")),
		From:        parseTimeQuery(c, "from"),
		To:          parseTimeQuery(c, "to"),
		Page:        parseIntQuery(c, "page", 1),
		PageSize:    parseIntQuery(c, "page_size", 20),
	}

	res, err := s.opts.Store.GlobalSearch(q)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "全文检索执行失败: " + err.Error()})
		return
	}
	c.JSON(http.StatusOK, res)
}

func (s *Server) handleSearchRecordings(c *gin.Context) {
	started := time.Now()
	q := store.RecordingSearchQuery{
		Q:           strings.TrimSpace(c.Query("q")),
		SessionType: strings.TrimSpace(c.Query("session_type")),
		Protocol:    strings.TrimSpace(c.Query("protocol")),
		Host:        strings.TrimSpace(c.Query("host")),
		Username:    strings.TrimSpace(c.Query("username")),
		From:        parseTimeQuery(c, "from"),
		To:          parseTimeQuery(c, "to"),
		Page:        parseIntQuery(c, "page", 1),
		PageSize:    parseIntQuery(c, "page_size", 20),
	}

	items, total, err := s.opts.Store.SearchRecordingChunks(q)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "录像搜屏失败: " + err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"items":     items,
		"total":     total,
		"page":      q.Page,
		"page_size": q.PageSize,
		"engine":    s.opts.Store.FTSEngine(),
		"took_ms":   time.Since(started).Milliseconds(),
	})
}

func (s *Server) handleSearchIndexStatus(c *gin.Context) {
	st := s.opts.Store.GetSearchIndexStatus()
	queueLen := 0
	running := false
	if s.indexer != nil {
		queueLen = len(s.indexer.jobs)
		running = s.indexer.backfillRunning.Load()
	}
	c.JSON(http.StatusOK, gin.H{
		"status":           st,
		"queue_pending":    queueLen,
		"backfill_running": running,
	})
}

func (s *Server) handleBackfillSearchIndex(c *gin.Context) {
	var body struct {
		Force bool `json:"force"`
		Limit int  `json:"limit"`
	}
	_ = c.ShouldBindJSON(&body)
	if body.Limit <= 0 || body.Limit > 2000 {
		body.Limit = 500
	}

	ctx, cancel := context.WithTimeout(c.Request.Context(), 2*time.Minute)
	defer cancel()

	ttyN, sshN, chunksN, failed := s.indexer.Backfill(ctx, body.Force, body.Limit)
	u := currentUser(c)
	if u != nil {
		s.opts.Store.RecordOpLog(u.ID, u.Username, u.Role, "SEARCH_INDEX_BACKFILL", "search",
			fmt.Sprintf("force=%v tty=%d ssh=%d chunks=%d failed=%d", body.Force, ttyN, sshN, chunksN, failed), c.ClientIP(), "success")
	}

	c.JSON(http.StatusOK, gin.H{
		"ok":            true,
		"indexed_tty":   ttyN,
		"indexed_ssh":   sshN,
		"chunks_written": chunksN,
		"failed":        failed,
		"status":        s.opts.Store.GetSearchIndexStatus(),
	})
}

func (s *Server) handleRebuildSearchIndex(c *gin.Context) {
	var body struct {
		ForceRecordings bool `json:"force_recordings"`
	}
	_ = c.ShouldBindJSON(&body)

	if err := s.opts.Store.RebuildFTSIndexes(); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "重建倒排索引失败: " + err.Error()})
		return
	}

	ctx, cancel := context.WithTimeout(c.Request.Context(), 2*time.Minute)
	defer cancel()
	ttyN, sshN, chunksN, failed := s.indexer.Backfill(ctx, body.ForceRecordings, 500)

	u := currentUser(c)
	if u != nil {
		s.opts.Store.RecordOpLog(u.ID, u.Username, u.Role, "SEARCH_FTS_REBUILD", "search",
			fmt.Sprintf("engine=%s force_rec=%v tty=%d ssh=%d chunks=%d failed=%d", s.opts.Store.FTSEngine(), body.ForceRecordings, ttyN, sshN, chunksN, failed), c.ClientIP(), "success")
	}

	c.JSON(http.StatusOK, gin.H{
		"ok":             true,
		"engine":         s.opts.Store.FTSEngine(),
		"indexed_tty":    ttyN,
		"indexed_ssh":    sshN,
		"chunks_written": chunksN,
		"failed":         failed,
		"status":         s.opts.Store.GetSearchIndexStatus(),
	})
}
