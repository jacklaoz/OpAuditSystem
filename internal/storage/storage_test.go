package storage_test

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"op-audit/internal/storage"
)

func decodeAWSChunked(r io.Reader) ([]byte, error) {
	br := bufio.NewReader(r)
	var out bytes.Buffer
	for {
		line, err := br.ReadString('\n')
		if err != nil && err != io.EOF {
			return nil, err
		}
		line = strings.TrimSpace(line)
		if line == "" {
			if err == io.EOF {
				break
			}
			continue
		}
		semi := strings.IndexByte(line, ';')
		hexLen := line
		if semi >= 0 {
			hexLen = line[:semi]
		}
		n, parseErr := strconv.ParseInt(strings.TrimSpace(hexLen), 16, 64)
		if parseErr != nil {
			return nil, parseErr
		}
		if n == 0 {
			break
		}
		chunk := make([]byte, n)
		if _, err := io.ReadFull(br, chunk); err != nil {
			return nil, err
		}
		out.Write(chunk)
		// consume trailing \r\n
		_, _ = br.ReadString('\n')
	}
	return out.Bytes(), nil
}

// mockS3Server 轻量内嵌 S3 兼容服务端（校验 SigV4 Authorization 头，支持 Bucket 检查/创建与对象 PUT/HEAD/GET/DELETE）
type mockS3Server struct {
	mu      sync.Mutex
	buckets map[string]bool
	objects map[string][]byte
	meta    map[string]map[string]string
	srv     *httptest.Server
}

func newMockS3Server(t *testing.T) *mockS3Server {
	t.Helper()
	m := &mockS3Server{
		buckets: make(map[string]bool),
		objects: make(map[string][]byte),
		meta:    make(map[string]map[string]string),
	}
	m.srv = httptest.NewServer(http.HandlerFunc(m.handle))
	t.Cleanup(m.srv.Close)
	return m
}

func (m *mockS3Server) Endpoint() string {
	return strings.TrimPrefix(m.srv.URL, "http://")
}

func (m *mockS3Server) HasObject(bucket, key string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.objects[bucket+"/"+key]
	return ok
}

func (m *mockS3Server) handle(w http.ResponseWriter, r *http.Request) {
	if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 ") {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	trimmed := strings.TrimPrefix(r.URL.Path, "/")
	parts := strings.SplitN(trimmed, "/", 2)
	bucket := parts[0]
	key := ""
	if len(parts) == 2 {
		key = parts[1]
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	// Bucket 级别操作
	if key == "" {
		switch r.Method {
		case http.MethodHead:
			if m.buckets[bucket] {
				w.WriteHeader(http.StatusOK)
			} else {
				w.WriteHeader(http.StatusNotFound)
			}
		case http.MethodPut:
			m.buckets[bucket] = true
			w.WriteHeader(http.StatusOK)
		case http.MethodGet:
			if r.URL.Query().Has("location") {
				w.Header().Set("Content-Type", "application/xml")
				_, _ = w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?><LocationConstraint>us-east-1</LocationConstraint>`))
				return
			}
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
		return
	}

	if !m.buckets[bucket] {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	objID := bucket + "/" + key

	switch r.Method {
	case http.MethodPut:
		var body []byte
		if strings.HasPrefix(r.Header.Get("X-Amz-Content-Sha256"), "STREAMING-") {
			body, _ = decodeAWSChunked(r.Body)
		} else {
			body, _ = io.ReadAll(r.Body)
		}
		m.objects[objID] = body
		hdrs := make(map[string]string)
		for k, vs := range r.Header {
			if strings.HasPrefix(strings.ToLower(k), "x-amz-meta-") && len(vs) > 0 {
				hdrs[strings.ToLower(k)] = vs[0]
			}
		}
		m.meta[objID] = hdrs
		w.Header().Set("ETag", `"mock-etag-001"`)
		w.WriteHeader(http.StatusOK)
	case http.MethodHead:
		b, ok := m.objects[objID]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(b)))
		w.Header().Set("Content-Type", "application/gzip")
		w.Header().Set("Accept-Ranges", "bytes")
		w.Header().Set("ETag", `"mock-etag-001"`)
		w.Header().Set("Last-Modified", "Wed, 18 Dec 2026 00:00:00 GMT")
		w.WriteHeader(http.StatusOK)
	case http.MethodGet:
		b, ok := m.objects[objID]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(b)))
		w.Header().Set("Content-Type", "application/gzip")
		w.Header().Set("Accept-Ranges", "bytes")
		w.Header().Set("ETag", `"mock-etag-001"`)
		w.Header().Set("Last-Modified", "Wed, 18 Dec 2026 00:00:00 GMT")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(b)
	case http.MethodDelete:
		delete(m.objects, objID)
		delete(m.meta, objID)
		w.WriteHeader(http.StatusNoContent)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func TestSanitizeObjectKeySecurity(t *testing.T) {
	badKeys := []string{
		"",
		"   ",
		"../etc/passwd",
		"a/../../secret.cast.gz",
		"tty/foo\x00bar.cast.gz",
		strings.Repeat("a", 600),
	}
	for _, k := range badKeys {
		if _, err := storage.SanitizeObjectKey(k); err == nil {
			t.Fatalf("expected invalid object key %q to be rejected", k)
		}
	}
	good, err := storage.SanitizeObjectKey("/tty/agent-01/2026-12/sess.cast.gz")
	if err != nil || good != "tty/agent-01/2026-12/sess.cast.gz" {
		t.Fatalf("unexpected sanitized key: %q err=%v", good, err)
	}
}

func TestLocalPathGuardBlocksSymlinksAndNonCastFiles(t *testing.T) {
	dir := t.TempDir()
	secretFile := filepath.Join(dir, "secret.txt")
	_ = os.WriteFile(secretFile, []byte("TOP-SECRET"), 0600)
	symlinkCast := filepath.Join(dir, "evil.cast.gz")
	if err := os.Symlink(secretFile, symlinkCast); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	mgr, err := storage.NewManager(storage.Config{Backend: storage.BackendLocal, LocalDir: dir})
	if err != nil {
		t.Fatalf("new local manager: %v", err)
	}
	defer mgr.Close()

	// 严禁读取非 .cast.gz 文件或符号链接伪装的 .cast.gz
	if _, _, _, err := mgr.OpenStream(context.Background(), []string{secretFile, symlinkCast}, storage.BackendLocal, ""); err == nil {
		t.Fatalf("expected OpenStream to block non-cast and symlink files!")
	}
}

func TestS3ArchiveTransparentPlaybackAndDelete(t *testing.T) {
	s3Mock := newMockS3Server(t)
	dir := t.TempDir()

	mgr, err := storage.NewManager(storage.Config{
		Backend:          storage.BackendS3,
		LocalDir:         dir,
		S3Endpoint:       s3Mock.Endpoint(),
		S3Region:         "us-east-1",
		S3Bucket:         "audit-rec-bucket",
		S3Prefix:         "recordings",
		S3AccessKey:      "AKIA_TEST_SECRET_KEY_ID",
		S3SecretKey:      "SUPER_SECRET_S3_VALUE_999",
		S3UseSSL:         false,
		S3ForcePathStyle: true,
		S3AutoCreate:     true,
		DeleteLocalAfter: true,
	})
	if err != nil {
		t.Fatalf("new s3 manager: %v", err)
	}
	defer mgr.Close()

	// 校验 Summary 绝不泄露 AccessKey / SecretKey
	sumBytes, _ := json.Marshal(mgr.Summary())
	if strings.Contains(string(sumBytes), "AKIA_TEST") || strings.Contains(string(sumBytes), "SUPER_SECRET") {
		t.Fatalf("Summary leaked S3 credentials: %s", string(sumBytes))
	}

	// 1. 连通性读写删探针验证
	if err := mgr.TestConnection(context.Background()); err != nil {
		t.Fatalf("TestConnection failed: %v", err)
	}

	// 2. 写入真实 .cast.gz -> 归档 S3 -> 校验本地缓存被安全清理
	localCast := filepath.Join(dir, "demo.cast.gz")
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	_, _ = gw.Write([]byte("{\"version\":2,\"width\":80,\"height\":24}\n[0.1,\"o\",\"hello-s3\"]\n"))
	_ = gw.Close()
	if err := os.WriteFile(localCast, gzBuf.Bytes(), 0640); err != nil {
		t.Fatalf("write local cast: %v", err)
	}

	fullKey, size, sha, err := mgr.ArchiveFile(context.Background(), "tty/node1/2026-12/demo.cast.gz", localCast)
	if err != nil {
		t.Fatalf("ArchiveFile failed: %v", err)
	}
	if fullKey != "recordings/tty/node1/2026-12/demo.cast.gz" || size != int64(gzBuf.Len()) || len(sha) != 64 {
		t.Fatalf("unexpected archive result: key=%s size=%d sha=%s", fullKey, size, sha)
	}
	if _, err := os.Stat(localCast); !os.IsNotExist(err) {
		t.Fatalf("expected local cast to be deleted when DeleteLocalAfter=true")
	}
	if !s3Mock.HasObject("audit-rec-bucket", fullKey) {
		t.Fatalf("expected object %s in mock S3", fullKey)
	}

	// 3. 本地不存在时透明从 S3 流式拉取回放
	rc, src, gotSize, err := mgr.OpenStream(context.Background(), []string{localCast}, storage.BackendS3, fullKey)
	if err != nil {
		t.Fatalf("OpenStream from s3 failed: %v", err)
	}
	gotBytes, _ := io.ReadAll(rc)
	_ = rc.Close()
	if src != storage.BackendS3 || gotSize != size || !bytes.Equal(gotBytes, gzBuf.Bytes()) {
		t.Fatalf("unexpected S3 stream read: src=%s size=%d len=%d", src, gotSize, len(gotBytes))
	}

	// 4. 删除会话同时删除 S3 远端对象
	if err := mgr.Delete(context.Background(), []string{localCast}, storage.BackendS3, fullKey); err != nil {
		t.Fatalf("Delete s3 object failed: %v", err)
	}
	if s3Mock.HasObject("audit-rec-bucket", fullKey) {
		t.Fatalf("expected S3 object to be deleted")
	}
}
