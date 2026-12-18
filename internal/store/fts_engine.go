package store

import (
	"fmt"
	"log"
	"math"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"gorm.io/gorm"
)

// FTSTableSpec 定义单张表在 SQLite FTS5 (trigram) 与 MySQL FULLTEXT (ngram) 上的联合全文索引元信息
type FTSTableSpec struct {
	TableName      string
	SQLiteFTSTable string
	MySQLIndexName string
	Columns        []string // 列名（含 MySQL 保留字如 binary，会在 SQL 中安全反引号包裹）
}

var (
	ftsSpecSSHCommands = FTSTableSpec{
		TableName:      "ssh_command_logs",
		SQLiteFTSTable: "fts_ssh_commands",
		MySQLIndexName: "ft_ssh_cmd_ngram",
		Columns:        []string{"command", "asset_name", "host", "web_username", "matched_rule"},
	}
	ftsSpecAuditEvents = FTSTableSpec{
		TableName:      "audit_events",
		SQLiteFTSTable: "fts_audit_events",
		MySQLIndexName: "ft_audit_ev_ngram",
		Columns:        []string{"rule_id", "binary", "target", "username", "tty_name", "source", "note", "hostname", "agent_id"},
	}
	ftsSpecDBAuditLogs = FTSTableSpec{
		TableName:      "db_audit_logs",
		SQLiteFTSTable: "fts_db_audit_logs",
		MySQLIndexName: "ft_db_log_ngram",
		Columns:        []string{"statement", "asset_name", "host", "web_username", "matched_rule"},
	}
	ftsSpecRecordingChunks = FTSTableSpec{
		TableName:      "recording_text_chunks",
		SQLiteFTSTable: "fts_recording_chunks",
		MySQLIndexName: "ft_rec_chunk_ngram",
		Columns:        []string{"content", "host", "asset_name", "username", "agent_id"},
	}
)

// AllFTSTableSpecs 返回所有启用联合全文索引的表定义（供 DDL 初始化与方言单元测试共用）
func AllFTSTableSpecs() []FTSTableSpec {
	return []FTSTableSpec{
		ftsSpecSSHCommands,
		ftsSpecAuditEvents,
		ftsSpecDBAuditLogs,
		ftsSpecRecordingChunks,
	}
}

func quoteIdent(col string) string {
	return "`" + strings.ReplaceAll(col, "`", "") + "`"
}

func joinQuotedCols(cols []string) string {
	out := make([]string, len(cols))
	for i, c := range cols {
		out[i] = quoteIdent(c)
	}
	return strings.Join(out, ", ")
}

func joinPrefixedCols(prefix string, cols []string) string {
	out := make([]string, len(cols))
	for i, c := range cols {
		out[i] = prefix + "." + quoteIdent(c)
	}
	return strings.Join(out, ", ")
}

// BuildSQLiteFTS5DDLs 生成单张表的 SQLite FTS5 trigram 虚拟表及增删改同步触发器 DDL
func BuildSQLiteFTS5DDLs(spec FTSTableSpec) []string {
	cols := joinQuotedCols(spec.Columns)
	newCols := joinPrefixedCols("new", spec.Columns)
	oldCols := joinPrefixedCols("old", spec.Columns)
	vtab := spec.SQLiteFTSTable
	base := spec.TableName

	return []string{
		fmt.Sprintf(
			`CREATE VIRTUAL TABLE IF NOT EXISTS %s USING fts5(%s, content='%s', content_rowid='id', tokenize='trigram');`,
			vtab, cols, base,
		),
		fmt.Sprintf(
			`CREATE TRIGGER IF NOT EXISTS trg_%s_ai AFTER INSERT ON %s BEGIN
				INSERT INTO %s(rowid, %s) VALUES (new.id, %s);
			END;`,
			vtab, base, vtab, cols, newCols,
		),
		fmt.Sprintf(
			`CREATE TRIGGER IF NOT EXISTS trg_%s_ad AFTER DELETE ON %s BEGIN
				INSERT INTO %s(%s, rowid, %s) VALUES ('delete', old.id, %s);
			END;`,
			vtab, base, vtab, vtab, cols, oldCols,
		),
		fmt.Sprintf(
			`CREATE TRIGGER IF NOT EXISTS trg_%s_au AFTER UPDATE ON %s BEGIN
				INSERT INTO %s(%s, rowid, %s) VALUES ('delete', old.id, %s);
				INSERT INTO %s(rowid, %s) VALUES (new.id, %s);
			END;`,
			vtab, base, vtab, vtab, cols, oldCols, vtab, cols, newCols,
		),
	}
}

// BuildMySQLFullTextDDL 生成 MySQL 8.0 InnoDB FULLTEXT ngram（或标准 FULLTEXT）索引 DDL
func BuildMySQLFullTextDDL(spec FTSTableSpec, withNgram bool) string {
	cols := joinQuotedCols(spec.Columns)
	if withNgram {
		return fmt.Sprintf(
			"ALTER TABLE %s ADD FULLTEXT INDEX %s (%s) WITH PARSER ngram",
			quoteIdent(spec.TableName), quoteIdent(spec.MySQLIndexName), cols,
		)
	}
	return fmt.Sprintf(
		"ALTER TABLE %s ADD FULLTEXT INDEX %s (%s)",
		quoteIdent(spec.TableName), quoteIdent(spec.MySQLIndexName), cols,
	)
}

func (s *Store) FTSEngine() string {
	if s == nil || s.ftsEngine == "" {
		return FTSEngineLikeFallback
	}
	return s.ftsEngine
}

func (s *Store) initFullTextSearch() {
	s.ftsEngine = FTSEngineLikeFallback
	switch s.driver {
	case DBDriverSQLite:
		s.initSQLiteFTS5()
	case DBDriverMySQL:
		s.initMySQLFullText()
	}
}

func (s *Store) initSQLiteFTS5() {
	newlyCreated := false
	for _, spec := range AllFTSTableSpecs() {
		var existed int64
		_ = s.db.Raw("SELECT COUNT(1) FROM sqlite_master WHERE type='table' AND name = ?", spec.SQLiteFTSTable).Scan(&existed).Error
		for _, ddl := range BuildSQLiteFTS5DDLs(spec) {
			if err := s.db.Exec(ddl).Error; err != nil {
				log.Printf("[FTS WARN] sqlite fts5 init failed on %s: %v (fallback to LIKE)", spec.SQLiteFTSTable, err)
				s.ftsEngine = FTSEngineLikeFallback
				return
			}
		}
		if existed == 0 {
			newlyCreated = true
		}
	}
	s.ftsEngine = FTSEngineSQLiteTrigram
	if newlyCreated {
		if err := s.RebuildFTSIndexes(); err != nil {
			log.Printf("[FTS WARN] initial sqlite fts5 rebuild error: %v", err)
		}
	}
}

func (s *Store) initMySQLFullText() {
	ngramCount := 0
	plainCount := 0
	specs := AllFTSTableSpecs()
	for _, spec := range specs {
		var existed int64
		err := s.db.Raw(
			`SELECT COUNT(1) FROM information_schema.STATISTICS
			 WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND INDEX_NAME = ?`,
			spec.TableName, spec.MySQLIndexName,
		).Scan(&existed).Error
		if err != nil {
			log.Printf("[FTS WARN] query mysql information_schema failed: %v", err)
			s.ftsEngine = FTSEngineLikeFallback
			return
		}
		if existed > 0 {
			ngramCount++
			continue
		}
		if err := s.db.Exec(BuildMySQLFullTextDDL(spec, true)).Error; err == nil {
			ngramCount++
			continue
		}
		// 兼容旧版 MySQL / MariaDB 无 ngram 插件的场景：自动回退标准 FULLTEXT
		if err := s.db.Exec(BuildMySQLFullTextDDL(spec, false)).Error; err == nil {
			plainCount++
			continue
		} else {
			log.Printf("[FTS WARN] mysql fulltext index on %s failed: %v", spec.TableName, err)
			s.ftsEngine = FTSEngineLikeFallback
			return
		}
	}
	if ngramCount == len(specs) {
		s.ftsEngine = FTSEngineMySQLNgram
	} else if ngramCount+plainCount == len(specs) {
		s.ftsEngine = FTSEngineMySQLFulltext
	} else {
		s.ftsEngine = FTSEngineLikeFallback
	}
}

// RebuildFTSIndexes 重建全部全文倒排索引（SQLite 执行 FTS5 'rebuild'；MySQL 执行 OPTIMIZE TABLE 刷新全文缓存）
func (s *Store) RebuildFTSIndexes() error {
	switch s.ftsEngine {
	case FTSEngineSQLiteTrigram:
		for _, spec := range AllFTSTableSpecs() {
			sqlStmt := fmt.Sprintf("INSERT INTO %s(%s) VALUES('rebuild');", spec.SQLiteFTSTable, spec.SQLiteFTSTable)
			if err := s.db.Exec(sqlStmt).Error; err != nil {
				return fmt.Errorf("rebuild %s: %w", spec.SQLiteFTSTable, err)
			}
		}
		return nil
	case FTSEngineMySQLNgram, FTSEngineMySQLFulltext:
		for _, spec := range AllFTSTableSpecs() {
			_ = s.db.Exec("OPTIMIZE TABLE " + quoteIdent(spec.TableName)).Error
		}
		return nil
	default:
		return nil
	}
}

// ParseSearchTokens 安全切分用户输入关键字：支持双引号精确短语与空格多词 AND，过滤控制字符并限制长度/词数防 DoS
func ParseSearchTokens(raw string) []string {
	raw = strings.ReplaceAll(raw, "\x00", "")
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	// 截断超长查询（按 rune 截断避免切坏中文 UTF-8）
	if utf8.RuneCountInString(raw) > 200 {
		runes := []rune(raw)
		raw = string(runes[:200])
	}

	var tokens []string
	var cur strings.Builder
	inQuote := false
	flush := func() {
		tok := strings.TrimSpace(cur.String())
		cur.Reset()
		if tok != "" && len(tokens) < 12 {
			tokens = append(tokens, tok)
		}
	}

	for _, r := range raw {
		if r == '"' {
			if inQuote {
				flush()
				inQuote = false
			} else {
				flush()
				inQuote = true
			}
			continue
		}
		if !inQuote && unicode.IsSpace(r) {
			flush()
			continue
		}
		if unicode.IsControl(r) {
			continue
		}
		cur.WriteRune(r)
	}
	flush()
	return tokens
}

// QuoteFTS5Phrase 将单个关键词安全转义为 FTS5 短语字面量，彻底免疫 OR/NOT/NEAR/()/:/*/- 等语法注入
func QuoteFTS5Phrase(tok string) string {
	clean := strings.ReplaceAll(tok, "\x00", "")
	clean = strings.ReplaceAll(clean, `"`, `""`)
	return `"` + clean + `"`
}

// BuildFTS5MatchExpr 组合多个 >=3 rune 的词为 FTS5 trigram AND 表达式
func BuildFTS5MatchExpr(tokens []string) (matchExpr string, shortTokens []string) {
	var ftsParts []string
	for _, tok := range tokens {
		if utf8.RuneCountInString(tok) >= 3 {
			ftsParts = append(ftsParts, QuoteFTS5Phrase(tok))
		} else {
			shortTokens = append(shortTokens, tok)
		}
	}
	return strings.Join(ftsParts, " AND "), shortTokens
}

func hasNonWordPunct(s string) bool {
	for _, r := range s {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) && !unicode.IsSpace(r) {
			return true
		}
	}
	return false
}

// sanitizeMySQLBooleanTerm 清洗 MySQL IN BOOLEAN MODE 短语内的元字符
func sanitizeMySQLBooleanTerm(tok string) string {
	var b strings.Builder
	for _, r := range tok {
		switch r {
		case '+', '-', '>', '<', '(', ')', '~', '*', '"', '@', '\x00':
			b.WriteRune(' ')
		default:
			b.WriteRune(r)
		}
	}
	return strings.TrimSpace(b.String())
}

// BuildMySQLBooleanQuery 构造 MySQL 8.0 ngram IN BOOLEAN MODE 查询表达式，并标出需二次 LIKE 精确核验的短词/标点词
func BuildMySQLBooleanQuery(tokens []string, ngramMinLen int) (boolExpr string, likeVerifyTokens []string) {
	if ngramMinLen <= 0 {
		ngramMinLen = 2
	}
	var parts []string
	for _, tok := range tokens {
		cleaned := sanitizeMySQLBooleanTerm(tok)
		if utf8.RuneCountInString(cleaned) >= ngramMinLen {
			parts = append(parts, `+"`+cleaned+`"`)
			// MySQL ngram 会忽略标点（如 /、-、:），若原始词含标点，保留二次 LIKE 校验确保精确子串命中
			if hasNonWordPunct(tok) {
				likeVerifyTokens = append(likeVerifyTokens, tok)
			}
		} else {
			likeVerifyTokens = append(likeVerifyTokens, tok)
		}
	}
	return strings.Join(parts, " "), likeVerifyTokens
}

func appendMultiColLike(tx *gorm.DB, cols []string, token string) *gorm.DB {
	like := "%" + token + "%"
	clauses := make([]string, len(cols))
	args := make([]any, len(cols))
	for i, c := range cols {
		clauses[i] = quoteIdent(c) + " LIKE ?"
		args[i] = like
	}
	return tx.Where("("+strings.Join(clauses, " OR ")+")", args...)
}

// applyFullTextFilter 透明路由至 SQLite FTS5 trigram / MySQL FULLTEXT ngram / 短词 LIKE 混合检索
func (s *Store) applyFullTextFilter(tx *gorm.DB, spec FTSTableSpec, rawQuery string) *gorm.DB {
	tokens := ParseSearchTokens(rawQuery)
	if len(tokens) == 0 {
		return tx
	}

	switch s.ftsEngine {
	case FTSEngineSQLiteTrigram:
		matchExpr, shortTokens := BuildFTS5MatchExpr(tokens)
		if matchExpr != "" {
			sub := fmt.Sprintf("id IN (SELECT rowid FROM %s WHERE %s MATCH ?)", spec.SQLiteFTSTable, spec.SQLiteFTSTable)
			tx = tx.Where(sub, matchExpr)
		}
		for _, st := range shortTokens {
			tx = appendMultiColLike(tx, spec.Columns, st)
		}
		return tx

	case FTSEngineMySQLNgram:
		boolExpr, verifyTokens := BuildMySQLBooleanQuery(tokens, 2)
		if boolExpr != "" {
			tx = tx.Where("MATCH("+joinQuotedCols(spec.Columns)+") AGAINST(? IN BOOLEAN MODE)", boolExpr)
		}
		for _, vt := range verifyTokens {
			tx = appendMultiColLike(tx, spec.Columns, vt)
		}
		return tx

	case FTSEngineMySQLFulltext:
		boolExpr, verifyTokens := BuildMySQLBooleanQuery(tokens, 3)
		if boolExpr != "" {
			tx = tx.Where("MATCH("+joinQuotedCols(spec.Columns)+") AGAINST(? IN BOOLEAN MODE)", boolExpr)
		}
		for _, vt := range verifyTokens {
			tx = appendMultiColLike(tx, spec.Columns, vt)
		}
		return tx

	default:
		for _, tok := range tokens {
			tx = appendMultiColLike(tx, spec.Columns, tok)
		}
		return tx
	}
}

// ==================== 跨录像全文搜屏 & 全局联合搜索 ====================

type RecordingSearchQuery struct {
	Q           string
	SessionType string // "" | "tty" | "ssh"
	Protocol    string // "" | "ebpf_tty" | "webssh" | "ssh_gateway" | "k8s_exec"
	Host        string
	Username    string
	From        *time.Time
	To          *time.Time
	Page        int
	PageSize    int
}

// RecordingSearchHit 单条录像搜屏命中结果（含精确到 0.1s 的跳秒时间戳与 XSS 安全的分段高亮片段）
type RecordingSearchHit struct {
	ChunkID       uint      `json:"chunk_id"`
	SessionType   string    `json:"session_type"` // tty | ssh
	SessionID     uint      `json:"session_id"`
	SessionUID    string    `json:"session_uid"`
	Protocol      string    `json:"protocol"`
	AgentID       string    `json:"agent_id"`
	Host          string    `json:"host"`
	AssetName     string    `json:"asset_name"`
	Username      string    `json:"username"`
	MatchSec      float64   `json:"match_sec"`      // 命中行精确相对秒数，用于回放器直跳
	StartSec      float64   `json:"start_sec"`
	EndSec        float64   `json:"end_sec"`
	MatchLine     string    `json:"match_line"`     // 命中的整行纯文本
	SnippetBefore string    `json:"snippet_before"` // 高亮前文本
	SnippetMatch  string    `json:"snippet_match"`  // 高亮命中词
	SnippetAfter  string    `json:"snippet_after"`  // 高亮后文本
	ContextBefore string    `json:"context_before"` // 前一行上下文
	ContextAfter  string    `json:"context_after"`  // 后一行上下文
	HitCount      int       `json:"hit_count"`      // 本切片内命中行数
	RecordedAt    time.Time `json:"recorded_at"`
}

func (s *Store) SearchRecordingChunks(q RecordingSearchQuery) ([]RecordingSearchHit, int64, error) {
	page, pageSize := normalizePagination(q.Page, q.PageSize)
	tokens := ParseSearchTokens(q.Q)
	if len(tokens) == 0 {
		return []RecordingSearchHit{}, 0, nil
	}

	tx := s.db.Model(&RecordingTextChunk{})
	tx = s.applyFullTextFilter(tx, ftsSpecRecordingChunks, q.Q)

	if st := strings.ToLower(strings.TrimSpace(q.SessionType)); st != "" {
		tx = tx.Where("session_type = ?", st)
	}
	if proto := strings.ToLower(strings.TrimSpace(q.Protocol)); proto != "" {
		tx = tx.Where("protocol = ?", proto)
	}
	if host := strings.TrimSpace(q.Host); host != "" {
		like := "%" + host + "%"
		tx = tx.Where("host LIKE ? OR asset_name LIKE ?", like, like)
	}
	if user := strings.TrimSpace(q.Username); user != "" {
		tx = tx.Where("username = ?", user)
	}
	if q.From != nil {
		tx = tx.Where("recorded_at >= ?", *q.From)
	}
	if q.To != nil {
		tx = tx.Where("recorded_at <= ?", *q.To)
	}

	var total int64
	if err := tx.Count(&total).Error; err != nil {
		return nil, 0, err
	}

	var chunks []RecordingTextChunk
	if err := tx.Order("recorded_at DESC, session_id DESC, chunk_seq ASC").
		Offset((page - 1) * pageSize).
		Limit(pageSize).
		Find(&chunks).Error; err != nil {
		return nil, 0, err
	}

	hits := make([]RecordingSearchHit, 0, len(chunks))
	for _, ch := range chunks {
		hits = append(hits, buildRecordingSearchHit(ch, tokens))
	}
	return hits, total, nil
}

// buildRecordingSearchHit 从命中的切片中定位精确行、精确相对秒数以及分段高亮上下文
func buildRecordingSearchHit(ch RecordingTextChunk, tokens []string) RecordingSearchHit {
	lines := strings.Split(ch.Content, "\n")
	timeParts := strings.Split(ch.LineTimes, ",")

	parseLineTime := func(idx int) float64 {
		if idx >= 0 && idx < len(timeParts) {
			if v, err := strconv.ParseFloat(strings.TrimSpace(timeParts[idx]), 64); err == nil && !math.IsNaN(v) && !math.IsInf(v, 0) && v >= 0 {
				return v
			}
		}
		return ch.StartSec
	}

	lowerTokens := make([]string, len(tokens))
	for i, t := range tokens {
		lowerTokens[i] = strings.ToLower(t)
	}

	bestIdx := -1
	bestScore := 0
	bestMatchTok := ""
	hitCount := 0

	for i, line := range lines {
		low := strings.ToLower(line)
		score := 0
		firstTok := ""
		for j, lt := range lowerTokens {
			if lt != "" && strings.Contains(low, lt) {
				score++
				if firstTok == "" {
					firstTok = tokens[j]
				}
			}
		}
		if score > 0 {
			hitCount++
			if score > bestScore {
				bestScore = score
				bestIdx = i
				bestMatchTok = firstTok
			}
		}
	}

	if bestIdx < 0 {
		// 命中来自元数据字段（host / username / asset_name），展示切片首行
		bestIdx = 0
		if len(tokens) > 0 {
			bestMatchTok = tokens[0]
		}
	}

	matchLine := ""
	if bestIdx >= 0 && bestIdx < len(lines) {
		matchLine = lines[bestIdx]
	}
	ctxBefore := ""
	if bestIdx > 0 && bestIdx-1 < len(lines) {
		ctxBefore = trimSnippetEdge(lines[bestIdx-1], 140)
	}
	ctxAfter := ""
	if bestIdx+1 >= 0 && bestIdx+1 < len(lines) {
		ctxAfter = trimSnippetEdge(lines[bestIdx+1], 140)
	}

	before, matched, after := extractSafeSnippet(matchLine, bestMatchTok, 180)
	matchSec := parseLineTime(bestIdx)
	if hitCount == 0 {
		hitCount = 1
	}

	return RecordingSearchHit{
		ChunkID:       ch.ID,
		SessionType:   ch.SessionType,
		SessionID:     ch.SessionID,
		SessionUID:    ch.SessionUID,
		Protocol:      ch.Protocol,
		AgentID:       ch.AgentID,
		Host:          ch.Host,
		AssetName:     ch.AssetName,
		Username:      ch.Username,
		MatchSec:      math.Round(matchSec*10) / 10,
		StartSec:      ch.StartSec,
		EndSec:        ch.EndSec,
		MatchLine:     trimSnippetEdge(matchLine, 260),
		SnippetBefore: before,
		SnippetMatch:  matched,
		SnippetAfter:  after,
		ContextBefore: ctxBefore,
		ContextAfter:  ctxAfter,
		HitCount:      hitCount,
		RecordedAt:    ch.RecordedAt,
	}
}

func trimSnippetEdge(s string, maxRunes int) string {
	runes := []rune(s)
	if len(runes) <= maxRunes {
		return s
	}
	return string(runes[:maxRunes]) + "…"
}

func extractSafeSnippet(line, token string, maxRunes int) (before, match, after string) {
	if line == "" {
		return "", "", ""
	}
	if token == "" {
		return trimSnippetEdge(line, maxRunes), "", ""
	}
	lowLine := strings.ToLower(line)
	lowTok := strings.ToLower(token)
	byteIdx := strings.Index(lowLine, lowTok)
	if byteIdx < 0 {
		return trimSnippetEdge(line, maxRunes), "", ""
	}
	// 通过 rune 偏移安全切片，防止中英文大小写折叠字节差异
	lineRunes := []rune(line)
	tokLen := utf8.RuneCountInString(token)
	startRune := utf8.RuneCountInString(lowLine[:byteIdx])
	if startRune < 0 || startRune > len(lineRunes) {
		return trimSnippetEdge(line, maxRunes), "", ""
	}
	endRune := startRune + tokLen
	if endRune > len(lineRunes) {
		endRune = len(lineRunes)
	}

	halfCtx := (maxRunes - tokLen) / 2
	if halfCtx < 24 {
		halfCtx = 24
	}
	winStart := startRune - halfCtx
	prefixEllipsis := ""
	if winStart > 0 {
		prefixEllipsis = "…"
	} else {
		winStart = 0
	}
	winEnd := endRune + halfCtx
	suffixEllipsis := ""
	if winEnd < len(lineRunes) {
		suffixEllipsis = "…"
	} else {
		winEnd = len(lineRunes)
	}

	before = prefixEllipsis + string(lineRunes[winStart:startRune])
	match = string(lineRunes[startRune:endRune])
	after = string(lineRunes[endRune:winEnd]) + suffixEllipsis
	return before, match, after
}

// GlobalSearchQuery 统一全局全文检索参数
type GlobalSearchQuery struct {
	Q           string
	Scope       string // "all" | "recordings" | "commands" | "events" | "db"
	SessionType string // 仅 recordings 生效: "" | "tty" | "ssh"
	Protocol    string // 仅 recordings 生效
	Host        string
	Username    string
	From        *time.Time
	To          *time.Time
	Page        int
	PageSize    int
}

type GlobalSearchResult struct {
	Query           string               `json:"query"`
	Scope           string               `json:"scope"`
	Engine          string               `json:"engine"`
	DBDriver        string               `json:"db_driver"`
	TookMs          int64                `json:"took_ms"`
	Page            int                  `json:"page"`
	PageSize        int                  `json:"page_size"`
	Recordings      []RecordingSearchHit `json:"recordings"`
	RecordingsTotal int64                `json:"recordings_total"`
	Commands        []SSHCommandLog      `json:"commands"`
	CommandsTotal   int64                `json:"commands_total"`
	Events          []AuditEvent         `json:"events"`
	EventsTotal     int64                `json:"events_total"`
	DBLogs          []DBAuditLog         `json:"db_logs"`
	DBLogsTotal     int64                `json:"db_logs_total"`
}

// GlobalSearch 跨录像屏幕文本 + SSH/K8s 命令 + eBPF 内核拦截事件 + 数据库 SQL 审计联合全文检索
func (s *Store) GlobalSearch(q GlobalSearchQuery) (*GlobalSearchResult, error) {
	started := time.Now()
	page, pageSize := normalizePagination(q.Page, q.PageSize)
	scope := strings.ToLower(strings.TrimSpace(q.Scope))
	if scope == "" {
		scope = "all"
	}

	res := &GlobalSearchResult{
		Query:      strings.TrimSpace(q.Q),
		Scope:      scope,
		Engine:     s.FTSEngine(),
		DBDriver:   s.DBDriver(),
		Page:       page,
		PageSize:   pageSize,
		Recordings: []RecordingSearchHit{},
		Commands:   []SSHCommandLog{},
		Events:     []AuditEvent{},
		DBLogs:     []DBAuditLog{},
	}

	if len(ParseSearchTokens(q.Q)) == 0 {
		return res, nil
	}

	// all 模式下每类返回预览条数（上限 10 条），单类 Tab 下返回完整分页
	limit := pageSize
	if scope == "all" && limit > 10 {
		limit = 10
	}

	if scope == "all" || scope == "recordings" {
		hits, total, err := s.SearchRecordingChunks(RecordingSearchQuery{
			Q:           q.Q,
			SessionType: q.SessionType,
			Protocol:    q.Protocol,
			Host:        q.Host,
			Username:    q.Username,
			From:        q.From,
			To:          q.To,
			Page:        page,
			PageSize:    limit,
		})
		if err != nil {
			return nil, fmt.Errorf("search recordings: %w", err)
		}
		res.Recordings = hits
		res.RecordingsTotal = total
	}

	if scope == "all" || scope == "commands" {
		cmds, total, err := s.ListSSHCommands(SSHCommandQuery{
			Q:           q.Q,
			Host:        q.Host,
			WebUsername: q.Username,
			From:        q.From,
			To:          q.To,
			Page:        page,
			PageSize:    limit,
		})
		if err != nil {
			return nil, fmt.Errorf("search commands: %w", err)
		}
		res.Commands = cmds
		res.CommandsTotal = total
	}

	if scope == "all" || scope == "events" {
		evs, total, err := s.ListAuditEvents(EventQuery{
			Q:        q.Q,
			Hostname: q.Host,
			Username: q.Username,
			From:     q.From,
			To:       q.To,
			Page:     page,
			PageSize: limit,
		})
		if err != nil {
			return nil, fmt.Errorf("search events: %w", err)
		}
		res.Events = evs
		res.EventsTotal = total
	}

	if scope == "all" || scope == "db" {
		logs, total, err := s.ListDBAuditLogs(DBAuditQuery{
			Q:           q.Q,
			WebUsername: q.Username,
			Page:        page,
			PageSize:    limit,
		})
		if err != nil {
			return nil, fmt.Errorf("search db logs: %w", err)
		}
		res.DBLogs = logs
		res.DBLogsTotal = total
	}

	res.TookMs = time.Since(started).Milliseconds()
	return res, nil
}

// SearchIndexStatus 返回当前全文检索引擎运行状态与覆盖率统计
type SearchIndexStatus struct {
	Engine            string `json:"engine"`
	DBDriver          string `json:"db_driver"`
	Tokenizer         string `json:"tokenizer"`
	TotalTTYSessions  int64  `json:"total_tty_sessions"`
	TotalSSHSessions  int64  `json:"total_ssh_sessions"`
	IndexedRecordings int64  `json:"indexed_recordings"`
	EmptyRecordings   int64  `json:"empty_recordings"`
	ErrorRecordings   int64  `json:"error_recordings"`
	PendingRecordings int64  `json:"pending_recordings"`
	TotalTextChunks   int64  `json:"total_text_chunks"`
	TotalIndexedChars int64  `json:"total_indexed_chars"`
	TotalCommands     int64  `json:"total_commands"`
	TotalAuditEvents  int64  `json:"total_audit_events"`
	TotalDBAuditLogs  int64  `json:"total_db_audit_logs"`
}

func (s *Store) GetSearchIndexStatus() SearchIndexStatus {
	st := SearchIndexStatus{
		Engine:   s.FTSEngine(),
		DBDriver: s.DBDriver(),
	}
	switch st.Engine {
	case FTSEngineSQLiteTrigram:
		st.Tokenizer = "FTS5 trigram (CGO=0, 任意子串/中文/命令片段)"
	case FTSEngineMySQLNgram:
		st.Tokenizer = "InnoDB FULLTEXT WITH PARSER ngram (中文+子串)"
	case FTSEngineMySQLFulltext:
		st.Tokenizer = "InnoDB FULLTEXT"
	default:
		st.Tokenizer = "SQL LIKE Fallback"
	}

	_ = s.db.Model(&TTYSession{}).Count(&st.TotalTTYSessions).Error
	_ = s.db.Model(&SSHSession{}).Count(&st.TotalSSHSessions).Error
	_ = s.db.Model(&RecordingIndexState{}).Where("status = ?", RecordingIndexStatusIndexed).Count(&st.IndexedRecordings).Error
	_ = s.db.Model(&RecordingIndexState{}).Where("status = ?", RecordingIndexStatusEmpty).Count(&st.EmptyRecordings).Error
	_ = s.db.Model(&RecordingIndexState{}).Where("status = ?", RecordingIndexStatusError).Count(&st.ErrorRecordings).Error
	_ = s.db.Model(&RecordingTextChunk{}).Count(&st.TotalTextChunks).Error
	_ = s.db.Model(&RecordingIndexState{}).Select("COALESCE(SUM(char_count), 0)").Scan(&st.TotalIndexedChars).Error
	_ = s.db.Model(&SSHCommandLog{}).Count(&st.TotalCommands).Error
	_ = s.db.Model(&AuditEvent{}).Count(&st.TotalAuditEvents).Error
	_ = s.db.Model(&DBAuditLog{}).Count(&st.TotalDBAuditLogs).Error

	totalRecs := st.TotalTTYSessions + st.TotalSSHSessions
	doneRecs := st.IndexedRecordings + st.EmptyRecordings
	if totalRecs > doneRecs {
		st.PendingRecordings = totalRecs - doneRecs
	}
	return st
}
