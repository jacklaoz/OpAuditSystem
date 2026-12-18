package store_test

import (
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"op-audit/internal/store"

	"gorm.io/gorm/schema"
)

func TestBuildMySQLDSNAndPasswordSecurity(t *testing.T) {
	specialPass := `P@ss/w:o?rd#1&2=3!`
	dsn, err := store.BuildMySQLDSN(store.DBConfig{
		Driver:   store.DBDriverMySQL,
		Host:     "10.0.0.15",
		Port:     3307,
		User:     "audit_user",
		Password: specialPass,
		Database: "op_audit",
		TLS:      "preferred",
	})
	if err != nil {
		t.Fatalf("BuildMySQLDSN failed: %v", err)
	}
	if !strings.Contains(dsn, "parseTime=true") || !strings.Contains(dsn, "charset=utf8mb4") {
		t.Fatalf("expected parseTime=true & charset=utf8mb4 in dsn: %s", dsn)
	}
	if !strings.Contains(dsn, "tcp(10.0.0.15:3307)/op_audit") {
		t.Fatalf("unexpected tcp target in dsn: %s", dsn)
	}

	masked := store.MaskDSN(dsn)
	if strings.Contains(masked, specialPass) || strings.Contains(masked, "P@ss") {
		t.Fatalf("MaskDSN leaked password! got: %s", masked)
	}
	if masked != "mysql://audit_user:***@10.0.0.15:3307/op_audit" {
		t.Fatalf("unexpected masked DSN: %s", masked)
	}

	// 校验空库名/用户名被拒绝
	if _, err := store.BuildMySQLDSN(store.DBConfig{Driver: store.DBDriverMySQL, Host: "127.0.0.1"}); err == nil {
		t.Fatalf("expected error when mysql user/database missing")
	}
}

func TestAllModelsMySQLInnoDBIndexKeyLengths(t *testing.T) {
	// MySQL InnoDB utf8mb4 单列索引最大 3072 字节 (= 768 个 utf8mb4 字符)
	const maxMySQLIndexedChars = 768
	cache := &sync.Map{}
	namer := schema.NamingStrategy{}

	for _, model := range store.AllModels() {
		sc, err := schema.Parse(model, cache, namer)
		if err != nil {
			t.Fatalf("parse gorm schema %T: %v", model, err)
		}
		for _, idx := range sc.ParseIndexes() {
			totalChars := 0
			for _, f := range idx.Fields {
				if f.Field.DataType == schema.String {
					sz := f.Field.Size
					if sz <= 0 {
						sz = 191
					}
					totalChars += sz
				}
			}
			if totalChars > maxMySQLIndexedChars {
				t.Fatalf("model %s index %s exceeds MySQL utf8mb4 key limit (%d > %d chars)",
					sc.Name, idx.Name, totalChars, maxMySQLIndexedChars)
			}
		}
	}
}

func TestSQLiteStorageMetadataAndArchivalQueries(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "phase1.db")
	st, err := store.OpenWithConfig(store.DBConfig{Driver: store.DBDriverSQLite, Path: dbPath})
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer st.Close()

	if st.DBDriver() != store.DBDriverSQLite {
		t.Fatalf("expected driver sqlite, got %q", st.DBDriver())
	}

	now := time.Now()
	sess := &store.TTYSession{
		SessionUID: "agent-1:test.cast.gz",
		AgentID:    "agent-1",
		Hostname:   "node-1",
		SessionKey: "1_pts0_0",
		FileName:   "test.cast.gz",
		FilePath:   "/tmp/test.cast.gz",
		FileSize:   123,
		Status:     store.SessionStatusArchived,
		StartedAt:  now,
	}
	if err := st.CreateSession(sess); err != nil {
		t.Fatalf("create tty session: %v", err)
	}

	sshSess := &store.SSHSession{
		SessionUID:  "ssh-1",
		AssetName:   "prod",
		Host:        "10.0.0.1",
		Port:        22,
		RemoteUser:  "root",
		WebUserID:   1,
		WebUsername: "admin",
		Status:      store.SSHSessionClosed,
		FileName:    "ssh-1.cast.gz",
		FilePath:    "/tmp/ssh-1.cast.gz",
		FileSize:    456,
		StartedAt:   now,
	}
	if err := st.CreateSSHSession(sshSess); err != nil {
		t.Fatalf("create ssh session: %v", err)
	}

	pendingTTY, err := st.ListLocalSessionsForArchival(50)
	if err != nil || len(pendingTTY) != 1 {
		t.Fatalf("expected 1 local tty session for archival, got %d err=%v", len(pendingTTY), err)
	}
	pendingSSH, err := st.ListLocalSSHSessionsForArchival(50)
	if err != nil || len(pendingSSH) != 1 {
		t.Fatalf("expected 1 local ssh session for archival, got %d err=%v", len(pendingSSH), err)
	}

	if err := st.UpdateSessionStorageByUID(sess.SessionUID, store.StorageBackendS3, "recordings/tty/agent-1/2026-12/test.cast.gz", 123); err != nil {
		t.Fatalf("update tty storage: %v", err)
	}
	if err := st.UpdateSSHSessionStorageByUID(sshSess.SessionUID, store.StorageBackendS3, "recordings/webssh/2026-12/ssh-1.cast.gz", 456); err != nil {
		t.Fatalf("update ssh storage: %v", err)
	}

	cnts := st.GetStorageCounts()
	if cnts.TTYS3 != 1 || cnts.SSHS3 != 1 || cnts.TTYLocal != 0 || cnts.SSHLocal != 0 {
		t.Fatalf("unexpected storage counts after archival: %+v", cnts)
	}
}
