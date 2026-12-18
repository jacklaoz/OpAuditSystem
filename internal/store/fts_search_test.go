package store

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func buildTestCastGz(t *testing.T, frames [][3]any) []byte {
	t.Helper()
	var raw bytes.Buffer
	raw.WriteString(`{"version":2,"width":120,"height":36,"timestamp":1734500000,"title":"test"}` + "\n")
	for _, fr := range frames {
		b, err := json.Marshal(fr)
		if err != nil {
			t.Fatalf("marshal frame: %v", err)
		}
		raw.Write(b)
		raw.WriteByte('\n')
	}
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	if _, err := gw.Write(raw.Bytes()); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	if err := gw.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	return gzBuf.Bytes()
}

func TestSQLiteFTS5TrigramEngineTriggersAndHybridShortQuery(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "fts_test.db")
	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open sqlite failed: %v", err)
	}
	defer st.Close()

	if st.FTSEngine() != FTSEngineSQLiteTrigram {
		t.Fatalf("expected sqlite_fts5_trigram engine, got %q", st.FTSEngine())
	}

	// 验证 4 张 FTS5 虚拟表均已创建
	for _, spec := range AllFTSTableSpecs() {
		var cnt int64
		if err := st.db.Raw("SELECT COUNT(1) FROM sqlite_master WHERE type='table' AND name = ?", spec.SQLiteFTSTable).Scan(&cnt).Error; err != nil || cnt != 1 {
			t.Fatalf("expected FTS5 table %s to exist, cnt=%d err=%v", spec.SQLiteFTSTable, cnt, err)
		}
	}

	// 1. 插入 SSH 会话与命令（含中英文、标点、短命令）
	sshSess := &SSHSession{
		SessionUID:  "ssh-fts-1",
		AssetName:   "prod-api-01",
		Host:        "10.88.0.12",
		Port:        22,
		RemoteUser:  "root",
		WebUserID:   1,
		WebUsername: "alice",
		Status:      SSHSessionClosed,
		StartedAt:   time.Now(),
	}
	if err := st.CreateSSHSession(sshSess); err != nil {
		t.Fatalf("CreateSSHSession: %v", err)
	}

	cmds := []SSHCommandLog{
		{SessionID: sshSess.ID, SessionUID: sshSess.SessionUID, AssetName: "prod-api-01", Host: "10.88.0.12", RemoteUser: "root", WebUsername: "alice", Command: "chmod 777 /etc/shadow", RiskLevel: SSHRiskCritical, Action: "BLOCK", MatchedRule: "dangerous_chmod", RelSec: 5.2, ExecutedAt: time.Now()},
		{SessionID: sshSess.ID, SessionUID: sshSess.SessionUID, AssetName: "prod-api-01", Host: "10.88.0.12", RemoteUser: "root", WebUsername: "alice", Command: "rm -rf /tmp/cache", RiskLevel: SSHRiskHigh, Action: "ALERT", MatchedRule: "rm_recursive", RelSec: 9.8, ExecutedAt: time.Now()},
		{SessionID: sshSess.ID, SessionUID: sshSess.SessionUID, AssetName: "prod-api-01", Host: "10.88.0.12", RemoteUser: "root", WebUsername: "alice", Command: "echo 数据库备份完成", RiskLevel: SSHRiskNormal, Action: "ALLOW", RelSec: 12.1, ExecutedAt: time.Now()},
	}
	for i := range cmds {
		if err := st.CreateSSHCommandLog(&cmds[i]); err != nil {
			t.Fatalf("CreateSSHCommandLog %d: %v", i, err)
		}
	}

	// 2. 插入 eBPF AuditEvent 和 DB SQL 审计
	ev := &AuditEvent{
		AgentID:    "agent-hz-01",
		Hostname:   "db-master-01",
		EventType:  "EXEC_BLOCK",
		Severity:   "CRITICAL",
		RuleID:     "block_passwd_cat",
		Binary:     "/usr/bin/cat",
		Target:     "/etc/shadow",
		Username:   "bob",
		TTYName:    "pts/2",
		Source:     "lsm_bprm",
		OccurredAt: time.Now(),
	}
	if err := st.CreateAuditEvent(ev); err != nil {
		t.Fatalf("CreateAuditEvent: %v", err)
	}

	dbLog := &DBAuditLog{
		AssetID:     1,
		AssetName:   "orders-mysql",
		Engine:      "mysql",
		Host:        "10.10.2.5",
		WebUsername: "alice",
		Statement:   "DROP TABLE customer_payments_backup",
		RiskLevel:   "CRITICAL",
		Action:      "BLOCK",
		MatchedRule: "sql_drop_table",
		ExecutedAt:  time.Now(),
	}
	if err := st.CreateDBAuditLog(dbLog); err != nil {
		t.Fatalf("CreateDBAuditLog: %v", err)
	}

	// 3. 测试 FTS5 trigram 子串、大小写不敏感、中文、混合短词检索
	list, total, err := st.ListSSHCommands(SSHCommandQuery{Q: "SHADOW"})
	if err != nil || total != 1 || !strings.Contains(list[0].Command, "shadow") {
		t.Fatalf("expected case-insensitive trigram hit for SHADOW, total=%d err=%v", total, err)
	}

	// 中文 4 字子串命中
	_, total, err = st.ListSSHCommands(SSHCommandQuery{Q: "数据库备份"})
	if err != nil || total != 1 {
		t.Fatalf("expected CJK trigram hit for 数据库备份, total=%d err=%v", total, err)
	}

	// 短词 (<3 rune: "rm") 必须走混合 LIKE 兜底，不能误漏！
	_, total, err = st.ListSSHCommands(SSHCommandQuery{Q: "rm"})
	if err != nil || total != 1 {
		t.Fatalf("expected short-token fallback hit for 'rm', total=%d err=%v", total, err)
	}

	// 多词混合（短词 "rm" + 长词 "/tmp/cache"）
	_, total, err = st.ListSSHCommands(SSHCommandQuery{Q: "rm /tmp/cache"})
	if err != nil || total != 1 {
		t.Fatalf("expected hybrid short+fts hit for 'rm /tmp/cache', total=%d err=%v", total, err)
	}

	// FTS5 语法注入 / 恶意符号绝不能报 SQLite 语法错误
	for _, evil := range []string{`" OR 1=1 --`, `NOT () * : ^`, `"""`, `chmod AND OR NEAR/5`, `' UNION SELECT 1--`} {
		if _, _, err := st.ListSSHCommands(SSHCommandQuery{Q: evil}); err != nil {
			t.Fatalf("FTS5 injection payload %q caused error: %v", evil, err)
		}
	}

	// 4. 验证 .cast.gz 提取（去 ANSI/OSC/回车覆写/退格 + 精确到 0.1s 跳秒 + 上下文片段）
	castBytes := buildTestCastGz(t, [][3]any{
		{0.5, "o", "\x1b]0;root@prod-api-01\x07\x1b[32mroot@prod-api-01:~#\x1b[0m ls -la\r\n"},
		{2.1, "o", "total 32\r\n"},
		{8.4, "o", "Loading 10%\rLoading 50%\rDeploy status: \x1b[31mERR_TOKEN_EXPIRED_4019\x1b[0m\r\n"},
		{14.6, "o", "fix_typox\x08 -> 执行核心数据库迁移脚本\r\n"},
		{18.9, "o", "done.\r\n"},
	})

	meta := MetaFromSSHSession(sshSess)
	nChunks, err := st.IndexRecordingStream(meta, bytes.NewReader(castBytes))
	if err != nil || nChunks == 0 {
		t.Fatalf("IndexRecordingStream failed: chunks=%d err=%v", nChunks, err)
	}

	// 精确跳秒测试 1: 命中 8.4s 行的 ERR_TOKEN_EXPIRED_4019（且确认 \r 覆写已清理掉 "Loading 10%"）
	hits, total, err := st.SearchRecordingChunks(RecordingSearchQuery{Q: "ERR_TOKEN_EXPIRED"})
	if err != nil || total != 1 || len(hits) != 1 {
		t.Fatalf("expected 1 hit for ERR_TOKEN_EXPIRED, total=%d err=%v", total, err)
	}
	if hits[0].MatchSec != 8.4 {
		t.Fatalf("expected exact MatchSec=8.4, got %.1f", hits[0].MatchSec)
	}
	if strings.Contains(hits[0].MatchLine, "Loading 10%") || strings.Contains(hits[0].MatchLine, "\x1b") {
		t.Fatalf("expected clean ANSI/CR-stripped line, got %q", hits[0].MatchLine)
	}
	if hits[0].SnippetMatch != "ERR_TOKEN_EXPIRED" {
		t.Fatalf("expected SnippetMatch=ERR_TOKEN_EXPIRED, got %q", hits[0].SnippetMatch)
	}

	// 精确跳秒测试 2: 命中 14.6s 行的退格修复后文本与中文内容
	hits, total, err = st.SearchRecordingChunks(RecordingSearchQuery{Q: "核心数据库迁移"})
	if err != nil || total != 1 || hits[0].MatchSec != 14.6 {
		t.Fatalf("expected CJK hit at 14.6s, total=%d hits=%+v err=%v", total, hits, err)
	}
	if !strings.Contains(hits[0].MatchLine, "fix_typo ->") {
		t.Fatalf("expected backspace-cleaned 'fix_typo ->', got %q", hits[0].MatchLine)
	}

	// 5. 全局联合搜索测试（同一关键字同时命中共振）
	globalRes, err := st.GlobalSearch(GlobalSearchQuery{Q: "shadow", Scope: "all"})
	if err != nil {
		t.Fatalf("GlobalSearch failed: %v", err)
	}
	if globalRes.CommandsTotal != 1 || globalRes.EventsTotal != 1 {
		t.Fatalf("expected commands=1 & events=1 for 'shadow', got cmd=%d ev=%d", globalRes.CommandsTotal, globalRes.EventsTotal)
	}

	globalDB, err := st.GlobalSearch(GlobalSearchQuery{Q: "customer_payments", Scope: "all"})
	if err != nil || globalDB.DBLogsTotal != 1 {
		t.Fatalf("expected db_logs=1 for 'customer_payments', got %d err=%v", globalDB.DBLogsTotal, err)
	}

	// 6. 验证 RebuildFTSIndexes 与删除会话后 FTS5 自动同步清理
	if err := st.RebuildFTSIndexes(); err != nil {
		t.Fatalf("RebuildFTSIndexes failed: %v", err)
	}
	if _, err := st.DeleteSSHSession(sshSess.ID); err != nil {
		t.Fatalf("DeleteSSHSession failed: %v", err)
	}
	hitsAfterDel, totalAfterDel, err := st.SearchRecordingChunks(RecordingSearchQuery{Q: "ERR_TOKEN_EXPIRED"})
	if err != nil || totalAfterDel != 0 || len(hitsAfterDel) != 0 {
		t.Fatalf("expected 0 recording hits after deleting session, got total=%d err=%v", totalAfterDel, err)
	}
	_, cmdTotalAfterDel, err := st.ListSSHCommands(SSHCommandQuery{Q: "shadow"})
	if err != nil || cmdTotalAfterDel != 0 {
		t.Fatalf("expected 0 command hits after deleting session, got total=%d err=%v", cmdTotalAfterDel, err)
	}
}

func TestMySQLFullTextNgramDDLAndBooleanQueryBuilder(t *testing.T) {
	specs := AllFTSTableSpecs()
	if len(specs) != 4 {
		t.Fatalf("expected 4 FTS table specs, got %d", len(specs))
	}

	for _, spec := range specs {
		ddl := BuildMySQLFullTextDDL(spec, true)
		if !strings.Contains(ddl, "ADD FULLTEXT INDEX") || !strings.Contains(ddl, "WITH PARSER ngram") {
			t.Fatalf("invalid MySQL ngram DDL for %s: %s", spec.TableName, ddl)
		}
		if spec.TableName == "audit_events" && !strings.Contains(ddl, "`binary`") {
			t.Fatalf("expected MySQL reserved word `binary` to be backtick-quoted in DDL: %s", ddl)
		}
	}

	// 验证 MySQL ngram Boolean 查询构造：中文 2 字以上入 MATCH，标点路径保留 LIKE 二次精确验证，危险操作符被剥离
	tokens := ParseSearchTokens(`数据库 -rf /etc/passwd +drop* a`)
	boolExpr, verifyTokens := BuildMySQLBooleanQuery(tokens, 2)
	if !strings.Contains(boolExpr, `+"数据库"`) || !strings.Contains(boolExpr, `+"/etc/passwd"`) || !strings.Contains(boolExpr, `+"drop"`) {
		t.Fatalf("unexpected MySQL boolean expr: %q", boolExpr)
	}
	for _, bad := range []string{"*", "(", ")", "~", "@"} {
		if strings.Contains(boolExpr, bad) {
			t.Fatalf("unsafe MySQL boolean operator %q leaked into %q", bad, boolExpr)
		}
	}
	joinedVerify := strings.Join(verifyTokens, "|")
	if !strings.Contains(joinedVerify, "/etc/passwd") || !strings.Contains(joinedVerify, "-rf") || !strings.Contains(joinedVerify, "a") {
		t.Fatalf("expected punctuation & 1-char tokens in likeVerifyTokens, got %v", verifyTokens)
	}

	// 验证超长查询与超多 token 截断防 DoS
	longQuery := strings.Repeat("token ", 50)
	parsed := ParseSearchTokens(longQuery)
	if len(parsed) > 12 {
		t.Fatalf("expected token cap <= 12, got %d", len(parsed))
	}
}
