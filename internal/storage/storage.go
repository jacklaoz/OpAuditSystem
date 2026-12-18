package storage

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
)

const (
	BackendLocal = "local"
	BackendS3    = "s3"
)

// Config 录像存储引擎配置（缺省 local 本地磁盘，可选 s3 / MinIO / OSS / COS 对象存储归档）
type Config struct {
	Backend          string // local | s3
	LocalDir         string
	S3Endpoint       string
	S3Region         string
	S3Bucket         string
	S3Prefix         string
	S3AccessKey      string
	S3SecretKey      string
	S3UseSSL         bool
	S3ForcePathStyle bool
	S3AutoCreate     bool
	DeleteLocalAfter bool
}

// Summary 对外暴露的安全无密摘要（严禁包含 AccessKey / SecretKey）
type Summary struct {
	Backend          string `json:"backend"`
	LocalDir         string `json:"local_dir"`
	S3Enabled        bool   `json:"s3_enabled"`
	S3Endpoint       string `json:"s3_endpoint,omitempty"`
	S3Region         string `json:"s3_region,omitempty"`
	S3Bucket         string `json:"s3_bucket,omitempty"`
	S3Prefix         string `json:"s3_prefix,omitempty"`
	S3UseSSL         bool   `json:"s3_use_ssl"`
	DeleteLocalAfter bool   `json:"delete_local_after"`
	QueuePending     int    `json:"queue_pending"`
	ArchivedOK       int64  `json:"archived_ok"`
	ArchivedFailed   int64  `json:"archived_failed"`
}

type ArchiveJob struct {
	ObjectKey  string
	LocalPath  string
	OnArchived func(fullKey string, size int64, sha256Hex string)
}

type Manager struct {
	cfg        Config
	s3Client   *minio.Client
	queue      chan ArchiveJob
	stopCh     chan struct{}
	wg         sync.WaitGroup
	closeOnce  sync.Once
	archivedOK atomic.Int64
	archivedEr atomic.Int64
}

func NewManager(cfg Config) (*Manager, error) {
	backend := strings.ToLower(strings.TrimSpace(cfg.Backend))
	if backend == "" {
		backend = BackendLocal
	}
	cfg.Backend = backend
	cfg.S3Prefix = strings.Trim(strings.TrimSpace(cfg.S3Prefix), "/")

	m := &Manager{
		cfg:    cfg,
		queue:  make(chan ArchiveJob, 256),
		stopCh: make(chan struct{}),
	}

	if backend == BackendLocal {
		return m, nil
	}
	if backend != BackendS3 {
		return nil, fmt.Errorf("unsupported storage backend %q: must be local or s3", backend)
	}

	endpoint := strings.TrimSpace(cfg.S3Endpoint)
	if strings.HasPrefix(endpoint, "https://") {
		endpoint = strings.TrimPrefix(endpoint, "https://")
		cfg.S3UseSSL = true
	} else if strings.HasPrefix(endpoint, "http://") {
		endpoint = strings.TrimPrefix(endpoint, "http://")
	}
	endpoint = strings.TrimRight(endpoint, "/")
	if endpoint == "" {
		return nil, errors.New("s3 endpoint is required when storage backend is s3")
	}
	if strings.TrimSpace(cfg.S3Bucket) == "" {
		return nil, errors.New("s3 bucket is required when storage backend is s3")
	}
	if strings.TrimSpace(cfg.S3AccessKey) == "" || strings.TrimSpace(cfg.S3SecretKey) == "" {
		return nil, errors.New("s3 access_key and secret_key are required when storage backend is s3")
	}
	if strings.TrimSpace(cfg.S3Region) == "" {
		cfg.S3Region = "us-east-1"
	}
	cfg.S3Endpoint = endpoint
	m.cfg = cfg

	lookup := minio.BucketLookupAuto
	if cfg.S3ForcePathStyle {
		lookup = minio.BucketLookupPath
	}

	cli, err := minio.New(endpoint, &minio.Options{
		Creds:        credentials.NewStaticV4(cfg.S3AccessKey, cfg.S3SecretKey, ""),
		Secure:       cfg.S3UseSSL,
		Region:       cfg.S3Region,
		BucketLookup: lookup,
	})
	if err != nil {
		return nil, fmt.Errorf("init s3 client: %w", err)
	}
	m.s3Client = cli

	// 尝试检查/自动创建存储桶（失败仅记录告警，避免远端 S3 抖动阻断主服务启动）
	initCtx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	if err := m.ensureBucket(initCtx); err != nil {
		log.Printf("[STORAGE WARN] s3 bucket %q check failed on startup (will retry on archive): %v", cfg.S3Bucket, err)
	} else {
		log.Printf("[STORAGE] S3/MinIO archival ready (endpoint=%s bucket=%s prefix=%q ssl=%v delete_local=%v)",
			cfg.S3Endpoint, cfg.S3Bucket, cfg.S3Prefix, cfg.S3UseSSL, cfg.DeleteLocalAfter)
	}

	for i := 0; i < 2; i++ {
		m.wg.Add(1)
		go m.archiveWorker()
	}
	return m, nil
}

func (m *Manager) IsS3Enabled() bool {
	return m != nil && m.cfg.Backend == BackendS3 && m.s3Client != nil
}

func (m *Manager) Summary() Summary {
	if m == nil {
		return Summary{Backend: BackendLocal}
	}
	return Summary{
		Backend:          m.cfg.Backend,
		LocalDir:         m.cfg.LocalDir,
		S3Enabled:        m.IsS3Enabled(),
		S3Endpoint:       m.cfg.S3Endpoint,
		S3Region:         m.cfg.S3Region,
		S3Bucket:         m.cfg.S3Bucket,
		S3Prefix:         m.cfg.S3Prefix,
		S3UseSSL:         m.cfg.S3UseSSL,
		DeleteLocalAfter: m.cfg.DeleteLocalAfter,
		QueuePending:     len(m.queue),
		ArchivedOK:       m.archivedOK.Load(),
		ArchivedFailed:   m.archivedEr.Load(),
	}
}

func (m *Manager) Close() {
	if m == nil {
		return
	}
	m.closeOnce.Do(func() {
		close(m.stopCh)
		m.wg.Wait()
	})
}

func (m *Manager) ensureBucket(ctx context.Context) error {
	if !m.IsS3Enabled() {
		return nil
	}
	exists, err := m.s3Client.BucketExists(ctx, m.cfg.S3Bucket)
	if err != nil {
		return err
	}
	if exists {
		return nil
	}
	if !m.cfg.S3AutoCreate {
		return fmt.Errorf("s3 bucket %q does not exist", m.cfg.S3Bucket)
	}
	return m.s3Client.MakeBucket(ctx, m.cfg.S3Bucket, minio.MakeBucketOptions{Region: m.cfg.S3Region})
}

// SanitizeObjectKey 严格清洗对象键，防御路径穿越、空字节与非法前导斜杠
func SanitizeObjectKey(raw string) (string, error) {
	if strings.ContainsRune(raw, 0) {
		return "", errors.New("object key contains null byte")
	}
	raw = strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/")
	if raw == "" {
		return "", errors.New("empty object key")
	}
	for _, seg := range strings.Split(raw, "/") {
		if seg == ".." {
			return "", fmt.Errorf("invalid object key %q: path traversal denied", raw)
		}
	}
	cleaned := strings.TrimPrefix(path.Clean("/"+raw), "/")
	if cleaned == "" || cleaned == "." || len(cleaned) > 512 {
		return "", fmt.Errorf("invalid object key %q", raw)
	}
	return cleaned, nil
}

func (m *Manager) fullObjectKey(relKey string) (string, error) {
	cleanRel, err := SanitizeObjectKey(relKey)
	if err != nil {
		return "", err
	}
	if m.cfg.S3Prefix == "" {
		return cleanRel, nil
	}
	if strings.HasPrefix(cleanRel, m.cfg.S3Prefix+"/") {
		return cleanRel, nil
	}
	return SanitizeObjectKey(m.cfg.S3Prefix + "/" + cleanRel)
}

// isAllowedLocalRecordingPath 仅允许操作合法的 .cast.gz / .cast.gz.tmp 常规文件，杜绝任意文件读写风险
func isAllowedLocalRecordingPath(p string) bool {
	if strings.TrimSpace(p) == "" || strings.ContainsRune(p, 0) {
		return false
	}
	clean := filepath.Clean(p)
	low := strings.ToLower(clean)
	if !strings.HasSuffix(low, ".cast.gz") && !strings.HasSuffix(low, ".cast.gz.tmp") &&
		!strings.HasSuffix(low, ".guac.gz") && !strings.HasSuffix(low, ".rfb.gz") {
		return false
	}
	fi, err := os.Lstat(clean)
	if err != nil {
		return false
	}
	// 禁止跟随符号链接读取系统敏感文件
	return fi.Mode().IsRegular()
}

// ArchiveFile 同步上传本地 .cast.gz 文件至 S3/MinIO，校验 SHA-256 与字节长度后按需清理本地缓存
func (m *Manager) ArchiveFile(ctx context.Context, relKey, localPath string) (string, int64, string, error) {
	if !m.IsS3Enabled() {
		return "", 0, "", errors.New("s3 storage is not enabled")
	}
	if !isAllowedLocalRecordingPath(localPath) {
		return "", 0, "", fmt.Errorf("invalid local recording file: %q", localPath)
	}
	fullKey, err := m.fullObjectKey(relKey)
	if err != nil {
		return "", 0, "", err
	}
	if err := m.ensureBucket(ctx); err != nil {
		return "", 0, "", fmt.Errorf("ensure bucket: %w", err)
	}

	f, err := os.Open(localPath)
	if err != nil {
		return "", 0, "", err
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return "", 0, "", err
	}
	fileSize := st.Size()

	hasher := sha256.New()
	if _, err := io.Copy(hasher, f); err != nil {
		return "", 0, "", fmt.Errorf("hash local file: %w", err)
	}
	shaHex := hex.EncodeToString(hasher.Sum(nil))
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return "", 0, "", err
	}

	info, err := m.s3Client.PutObject(ctx, m.cfg.S3Bucket, fullKey, f, fileSize, minio.PutObjectOptions{
		ContentType: "application/gzip",
		UserMetadata: map[string]string{
			"sha256": shaHex,
		},
	})
	if err != nil {
		return "", 0, "", fmt.Errorf("s3 put %s: %w", fullKey, err)
	}
	if info.Size > 0 && info.Size != fileSize {
		return "", 0, "", fmt.Errorf("s3 upload size mismatch: got %d want %d", info.Size, fileSize)
	}

	if m.cfg.DeleteLocalAfter {
		_ = f.Close()
		if rmErr := os.Remove(localPath); rmErr != nil && !os.IsNotExist(rmErr) {
			log.Printf("[STORAGE WARN] remove local recording after s3 archive failed (%s): %v", localPath, rmErr)
		}
	}
	return fullKey, fileSize, shaHex, nil
}

// EnqueueArchive 将已落盘的录像异步投递到 S3 归档队列，绝不阻塞会话关闭主路径
func (m *Manager) EnqueueArchive(job ArchiveJob) bool {
	if !m.IsS3Enabled() || strings.TrimSpace(job.LocalPath) == "" || strings.TrimSpace(job.ObjectKey) == "" {
		return false
	}
	select {
	case m.queue <- job:
		return true
	default:
		m.archivedEr.Add(1)
		log.Printf("[STORAGE WARN] s3 archive queue full, dropped job key=%s (can backfill via /api/v1/storage/archive-pending)", job.ObjectKey)
		return false
	}
}

func (m *Manager) archiveWorker() {
	defer m.wg.Done()
	for {
		select {
		case <-m.stopCh:
			for {
				select {
				case job := <-m.queue:
					m.runArchiveJob(job)
				default:
					return
				}
			}
		case job := <-m.queue:
			m.runArchiveJob(job)
		}
	}
}

func (m *Manager) runArchiveJob(job ArchiveJob) {
	backoffs := []time.Duration{0, 1 * time.Second, 3 * time.Second}
	var lastErr error
	for attempt, wait := range backoffs {
		if wait > 0 {
			select {
			case <-m.stopCh:
				return
			case <-time.After(wait):
			}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		fullKey, size, sha, err := m.ArchiveFile(ctx, job.ObjectKey, job.LocalPath)
		cancel()
		if err == nil {
			m.archivedOK.Add(1)
			if job.OnArchived != nil {
				job.OnArchived(fullKey, size, sha)
			}
			return
		}
		lastErr = err
		log.Printf("[STORAGE WARN] s3 archive attempt %d/%d failed (key=%s): %v", attempt+1, len(backoffs), job.ObjectKey, err)
	}
	m.archivedEr.Add(1)
	log.Printf("[STORAGE ERR] s3 archive permanently failed after retries (key=%s): %v", job.ObjectKey, lastErr)
}

// OpenStream 透明打开录像流：优先命中本地热盘（含活跃 .tmp），本地不存在且已归档 S3 时直接从对象存储流式拉取
func (m *Manager) OpenStream(ctx context.Context, localCandidates []string, storageBackend, storageKey string) (io.ReadCloser, string, int64, error) {
	for _, p := range localCandidates {
		if !isAllowedLocalRecordingPath(p) {
			continue
		}
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		st, err := f.Stat()
		if err != nil || !st.Mode().IsRegular() {
			_ = f.Close()
			continue
		}
		return f, BackendLocal, st.Size(), nil
	}

	if m != nil && m.IsS3Enabled() && strings.TrimSpace(storageKey) != "" && (storageBackend == BackendS3 || storageBackend == "") {
		cleanKey, err := SanitizeObjectKey(storageKey)
		if err != nil {
			return nil, "", 0, err
		}
		obj, err := m.s3Client.GetObject(ctx, m.cfg.S3Bucket, cleanKey, minio.GetObjectOptions{})
		if err != nil {
			return nil, "", 0, err
		}
		info, err := obj.Stat()
		if err != nil {
			_ = obj.Close()
			return nil, "", 0, err
		}
		return obj, BackendS3, info.Size, nil
	}
	return nil, "", 0, os.ErrNotExist
}

// Delete 同步清理本地录像与 S3 对象
func (m *Manager) Delete(ctx context.Context, localCandidates []string, storageBackend, storageKey string) error {
	for _, p := range localCandidates {
		if isAllowedLocalRecordingPath(p) {
			_ = os.Remove(p)
		}
	}
	if m != nil && m.IsS3Enabled() && storageBackend == BackendS3 && strings.TrimSpace(storageKey) != "" {
		cleanKey, err := SanitizeObjectKey(storageKey)
		if err != nil {
			return err
		}
		return m.s3Client.RemoveObject(ctx, m.cfg.S3Bucket, cleanKey, minio.RemoveObjectOptions{})
	}
	return nil
}

// TestConnection 端到端验证 S3/MinIO 桶可写、可读、可删权限
func (m *Manager) TestConnection(ctx context.Context) error {
	if !m.IsS3Enabled() {
		return errors.New("当前为本地磁盘模式，未启用 S3/MinIO 对象存储")
	}
	if err := m.ensureBucket(ctx); err != nil {
		return fmt.Errorf("检查/创建存储桶失败: %w", err)
	}
	rnd := make([]byte, 8)
	_, _ = rand.Read(rnd)
	probeKey, err := m.fullObjectKey(".healthcheck-" + hex.EncodeToString(rnd))
	if err != nil {
		return err
	}
	payload := []byte("op-audit-s3-probe")
	if _, err := m.s3Client.PutObject(ctx, m.cfg.S3Bucket, probeKey, bytes.NewReader(payload), int64(len(payload)), minio.PutObjectOptions{
		ContentType: "text/plain",
	}); err != nil {
		return fmt.Errorf("S3 写入探针失败: %w", err)
	}
	if _, err := m.s3Client.StatObject(ctx, m.cfg.S3Bucket, probeKey, minio.StatObjectOptions{}); err != nil {
		return fmt.Errorf("S3 读取探针失败: %w", err)
	}
	if err := m.s3Client.RemoveObject(ctx, m.cfg.S3Bucket, probeKey, minio.RemoveObjectOptions{}); err != nil {
		return fmt.Errorf("S3 清理探针失败: %w", err)
	}
	return nil
}
