package protocols

import (
	"bufio"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"

	"op-audit/internal/store"

	mysqlDriver "github.com/go-sql-driver/mysql"
	_ "github.com/lib/pq"
)

const maxDBResultRows = 500

type DBStatementEval struct {
	RiskLevel   string
	MatchedRule string
	Action      string // ALLOW | ALERT | BLOCK
	Reason      string
}

type DBExecResult struct {
	Columns      []string   `json:"columns"`
	Rows         [][]string `json:"rows"`
	AffectedRows int64      `json:"affected_rows"`
	Truncated    bool       `json:"truncated"`
	DurationMs   int64      `json:"duration_ms"`
}

var (
	reSQLDropDB      = regexp.MustCompile(`(?i)\bDROP\s+(DATABASE|SCHEMA)\b`)
	reSQLDropTable   = regexp.MustCompile(`(?i)\bDROP\s+TABLE\b`)
	reSQLTruncate    = regexp.MustCompile(`(?i)\bTRUNCATE\s+(TABLE\s+)?[a-zA-Z0-9_` + "`" + `".]+`)
	reSQLDeleteNoWhr = regexp.MustCompile(`(?i)^\s*DELETE\s+FROM\b`)
	reSQLUpdateNoWhr = regexp.MustCompile(`(?i)^\s*UPDATE\s+\S+\s+SET\b`)
	reSQLWhere       = regexp.MustCompile(`(?i)\bWHERE\b`)
	reSQLFileExfil   = regexp.MustCompile(`(?i)\b(INTO\s+OUTFILE|INTO\s+DUMPFILE|LOAD_FILE\s*\(|COPY\s+.+\s+FROM\s+PROGRAM)\b`)
	reSQLPrivEsc     = regexp.MustCompile(`(?i)\b(GRANT\s+ALL|ALTER\s+USER|CREATE\s+USER|DROP\s+USER)\b`)
	reSQLComment     = regexp.MustCompile(`(?s)/\*.*?\*/|--[^\n]*`)
)

// EvaluateDBStatement 高危 SQL 与 Redis 命令防火墙（在发送到目标数据库前拦截破坏与脱库命令）
func EvaluateDBStatement(engine, rawStmt string) DBStatementEval {
	stmt := strings.TrimSpace(rawStmt)
	if stmt == "" {
		return DBStatementEval{RiskLevel: store.SSHRiskNormal, Action: store.SSHCmdActionAllow}
	}

	eng := strings.ToLower(strings.TrimSpace(engine))
	if eng == "redis" {
		args := splitRedisCommand(stmt)
		if len(args) == 0 {
			return DBStatementEval{RiskLevel: store.SSHRiskNormal, Action: store.SSHCmdActionAllow}
		}
		cmd := strings.ToUpper(args[0])
		switch cmd {
		case "FLUSHALL", "FLUSHDB":
			return DBStatementEval{RiskLevel: store.SSHRiskCritical, MatchedRule: "DB-REDIS-FLUSH", Action: store.SSHCmdActionBlock, Reason: "禁止清空 Redis 全库数据"}
		case "SHUTDOWN", "DEBUG", "SLAVEOF", "REPLICAOF", "MODULE", "SAVE", "BGSAVE":
			return DBStatementEval{RiskLevel: store.SSHRiskCritical, MatchedRule: "DB-REDIS-ADMIN", Action: store.SSHCmdActionBlock, Reason: "禁止执行 Redis 高危运维/停服指令"}
		case "CONFIG":
			if len(args) >= 2 && strings.EqualFold(args[1], "SET") {
				return DBStatementEval{RiskLevel: store.SSHRiskHigh, MatchedRule: "DB-REDIS-CONFIG", Action: store.SSHCmdActionBlock, Reason: "禁止动态篡改 Redis CONFIG SET"}
			}
			return DBStatementEval{RiskLevel: store.SSHRiskMedium, MatchedRule: "DB-REDIS-CONFIG-READ", Action: store.SSHCmdActionAlert, Reason: "读取 Redis 敏感配置"}
		case "KEYS":
			return DBStatementEval{RiskLevel: store.SSHRiskMedium, MatchedRule: "DB-REDIS-KEYS", Action: store.SSHCmdActionAlert, Reason: "KEYS 命令可能阻塞线上 Redis，建议改用 SCAN"}
		case "DEL", "UNLINK":
			return DBStatementEval{RiskLevel: store.SSHRiskMedium, MatchedRule: "DB-REDIS-DEL", Action: store.SSHCmdActionAlert, Reason: "删除 Redis 键记录审计"}
		}
		return DBStatementEval{RiskLevel: store.SSHRiskNormal, Action: store.SSHCmdActionAllow}
	}

	// SQL 引擎（MySQL / PostgreSQL）：先去除 SQL 注释，防止 /*...*/ 绕过正则
	cleaned := strings.TrimSpace(reSQLComment.ReplaceAllString(stmt, " "))
	if reSQLFileExfil.MatchString(cleaned) {
		return DBStatementEval{RiskLevel: store.SSHRiskCritical, MatchedRule: "DB-SQL-FILE-EXFIL", Action: store.SSHCmdActionBlock, Reason: "禁止通过 SQL 读写宿主机文件或执行外部程序"}
	}
	if reSQLDropDB.MatchString(cleaned) {
		return DBStatementEval{RiskLevel: store.SSHRiskCritical, MatchedRule: "DB-SQL-DROP-DB", Action: store.SSHCmdActionBlock, Reason: "禁止执行 DROP DATABASE/SCHEMA 删库操作"}
	}
	if reSQLDropTable.MatchString(cleaned) {
		return DBStatementEval{RiskLevel: store.SSHRiskCritical, MatchedRule: "DB-SQL-DROP-TABLE", Action: store.SSHCmdActionBlock, Reason: "禁止执行 DROP TABLE 删表操作"}
	}
	if reSQLTruncate.MatchString(cleaned) {
		return DBStatementEval{RiskLevel: store.SSHRiskHigh, MatchedRule: "DB-SQL-TRUNCATE", Action: store.SSHCmdActionBlock, Reason: "禁止执行 TRUNCATE 清表操作"}
	}
	// 分句检查每一条子语句（防御 SELECT 1; DROP TABLE users 多语句绕过）
	for _, part := range strings.Split(cleaned, ";") {
		p := strings.TrimSpace(part)
		if p == "" {
			continue
		}
		if reSQLDeleteNoWhr.MatchString(p) && !reSQLWhere.MatchString(p) {
			return DBStatementEval{RiskLevel: store.SSHRiskHigh, MatchedRule: "DB-SQL-DELETE-NOWHERE", Action: store.SSHCmdActionBlock, Reason: "禁止执行不带 WHERE 条件的全表 DELETE"}
		}
		if reSQLUpdateNoWhr.MatchString(p) && !reSQLWhere.MatchString(p) {
			return DBStatementEval{RiskLevel: store.SSHRiskHigh, MatchedRule: "DB-SQL-UPDATE-NOWHERE", Action: store.SSHCmdActionBlock, Reason: "禁止执行不带 WHERE 条件的全表 UPDATE"}
		}
	}
	if reSQLPrivEsc.MatchString(cleaned) {
		return DBStatementEval{RiskLevel: store.SSHRiskHigh, MatchedRule: "DB-SQL-PRIV-CHANGE", Action: store.SSHCmdActionAlert, Reason: "数据库账号或权限变更告警"}
	}
	return DBStatementEval{RiskLevel: store.SSHRiskNormal, Action: store.SSHCmdActionAllow}
}

// ExecuteDBStatement 执行已通过安全审计的 MySQL / PostgreSQL / Redis 语句
func ExecuteDBStatement(ctx context.Context, asset *store.DBAsset, password, stmt string) (*DBExecResult, error) {
	start := time.Now()
	eng := strings.ToLower(strings.TrimSpace(asset.Engine))
	switch eng {
	case "redis":
		res, err := executeRedisCommand(ctx, asset.Host, asset.Port, password, asset.DatabaseName, stmt)
		if res != nil {
			res.DurationMs = time.Since(start).Milliseconds()
		}
		return res, err
	case "mysql":
		mc := mysqlDriver.NewConfig()
		mc.User = asset.Username
		mc.Passwd = password
		mc.Net = "tcp"
		mc.Addr = net.JoinHostPort(asset.Host, strconv.Itoa(asset.Port))
		mc.DBName = asset.DatabaseName
		mc.ParseTime = true
		mc.Timeout = 8 * time.Second
		mc.ReadTimeout = 15 * time.Second
		mc.WriteTimeout = 15 * time.Second
		mc.MultiStatements = false // 强制禁用多语句执行防止注入绕过
		return executeSQL(ctx, "mysql", mc.FormatDSN(), stmt, start)
	case "postgres", "postgresql":
		dsn := fmt.Sprintf("host=%s port=%d user=%s password=%s dbname=%s sslmode=disable connect_timeout=8",
			quotePG(asset.Host), asset.Port, quotePG(asset.Username), quotePG(password), quotePG(asset.DatabaseName))
		return executeSQL(ctx, "postgres", dsn, stmt, start)
	default:
		return nil, fmt.Errorf("不支持的数据库类型 %q（支持 mysql / postgres / redis）", asset.Engine)
	}
}

func quotePG(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `'`, `\'`)
	return "'" + s + "'"
}

func executeSQL(ctx context.Context, driverName, dsn, stmt string, start time.Time) (*DBExecResult, error) {
	db, err := sql.Open(driverName, dsn)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)

	qCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	upper := strings.ToUpper(strings.TrimSpace(stmt))
	isQuery := strings.HasPrefix(upper, "SELECT") ||
		strings.HasPrefix(upper, "SHOW") ||
		strings.HasPrefix(upper, "DESCRIBE") ||
		strings.HasPrefix(upper, "DESC ") ||
		strings.HasPrefix(upper, "EXPLAIN") ||
		strings.HasPrefix(upper, "WITH ")

	if !isQuery {
		execRes, err := db.ExecContext(qCtx, stmt)
		if err != nil {
			return nil, err
		}
		aff, _ := execRes.RowsAffected()
		return &DBExecResult{
			Columns:      []string{"affected_rows"},
			Rows:         [][]string{{strconv.FormatInt(aff, 10)}},
			AffectedRows: aff,
			DurationMs:   time.Since(start).Milliseconds(),
		}, nil
	}

	rows, err := db.QueryContext(qCtx, stmt)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	cols, err := rows.Columns()
	if err != nil {
		return nil, err
	}
	out := &DBExecResult{Columns: cols, Rows: make([][]string, 0)}
	vals := make([]sql.RawBytes, len(cols))
	scanArgs := make([]any, len(cols))
	for i := range vals {
		scanArgs[i] = &vals[i]
	}
	for rows.Next() {
		if len(out.Rows) >= maxDBResultRows {
			out.Truncated = true
			break
		}
		if err := rows.Scan(scanArgs...); err != nil {
			return nil, err
		}
		row := make([]string, len(cols))
		for i, v := range vals {
			if v == nil {
				row[i] = "NULL"
			} else {
				row[i] = string(v)
			}
		}
		out.Rows = append(out.Rows, row)
	}
	out.AffectedRows = int64(len(out.Rows))
	out.DurationMs = time.Since(start).Milliseconds()
	return out, rows.Err()
}

// ==================== 纯 Go Redis RESP2 客户端（零外置依赖） ====================

func splitRedisCommand(line string) []string {
	var args []string
	var cur strings.Builder
	var quote byte
	for i := 0; i < len(line); i++ {
		ch := line[i]
		if quote != 0 {
			if ch == quote {
				quote = 0
			} else if ch == '\\' && i+1 < len(line) {
				i++
				cur.WriteByte(line[i])
			} else {
				cur.WriteByte(ch)
			}
			continue
		}
		switch ch {
		case '\'', '"':
			quote = ch
		case ' ', '\t', '\r', '\n':
			if cur.Len() > 0 {
				args = append(args, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteByte(ch)
		}
	}
	if cur.Len() > 0 {
		args = append(args, cur.String())
	}
	return args
}

func writeRESPArray(w io.Writer, args []string) error {
	if _, err := fmt.Fprintf(w, "*%d\r\n", len(args)); err != nil {
		return err
	}
	for _, a := range args {
		if _, err := fmt.Fprintf(w, "$%d\r\n%s\r\n", len(a), a); err != nil {
			return err
		}
	}
	return nil
}

func readRESPValue(r *bufio.Reader) (string, []string, error) {
	prefix, err := r.ReadByte()
	if err != nil {
		return "", nil, err
	}
	line, err := r.ReadString('\n')
	if err != nil {
		return "", nil, err
	}
	line = strings.TrimRight(line, "\r\n")
	switch prefix {
	case '+':
		return line, nil, nil
	case '-':
		return "", nil, errors.New(line)
	case ':':
		return line, nil, nil
	case '$':
		n, err := strconv.Atoi(line)
		if err != nil {
			return "", nil, err
		}
		if n < 0 {
			return "(nil)", nil, nil
		}
		buf := make([]byte, n+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return "", nil, err
		}
		return string(buf[:n]), nil, nil
	case '*':
		n, err := strconv.Atoi(line)
		if err != nil {
			return "", nil, err
		}
		if n < 0 {
			return "(nil)", nil, nil
		}
		arr := make([]string, 0, min(n, maxDBResultRows))
		for i := 0; i < n; i++ {
			v, sub, err := readRESPValue(r)
			if err != nil {
				return "", nil, err
			}
			if len(arr) < maxDBResultRows {
				if len(sub) > 0 {
					arr = append(arr, strings.Join(sub, ", "))
				} else {
					arr = append(arr, v)
				}
			}
		}
		return "", arr, nil
	default:
		return line, nil, nil
	}
}

func executeRedisCommand(ctx context.Context, host string, port int, password, dbIdx, rawCmd string) (*DBExecResult, error) {
	args := splitRedisCommand(rawCmd)
	if len(args) == 0 {
		return nil, errors.New("命令不能为空")
	}
	if port <= 0 {
		port = 6379
	}
	d := &net.Dialer{Timeout: 6 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	br := bufio.NewReader(conn)

	if strings.TrimSpace(password) != "" {
		if err := writeRESPArray(conn, []string{"AUTH", password}); err != nil {
			return nil, err
		}
		if _, _, err := readRESPValue(br); err != nil {
			return nil, fmt.Errorf("Redis AUTH 失败: %w", err)
		}
	}
	if dbNum := strings.TrimSpace(dbIdx); dbNum != "" && dbNum != "0" {
		if _, parseErr := strconv.Atoi(dbNum); parseErr == nil {
			if err := writeRESPArray(conn, []string{"SELECT", dbNum}); err != nil {
				return nil, err
			}
			if _, _, err := readRESPValue(br); err != nil {
				return nil, fmt.Errorf("Redis SELECT %s 失败: %w", dbNum, err)
			}
		}
	}

	if err := writeRESPArray(conn, args); err != nil {
		return nil, err
	}
	scalar, arr, err := readRESPValue(br)
	if err != nil {
		return nil, err
	}
	res := &DBExecResult{Columns: []string{"value"}, Rows: make([][]string, 0)}
	if arr != nil {
		for _, item := range arr {
			res.Rows = append(res.Rows, []string{item})
		}
		res.AffectedRows = int64(len(res.Rows))
	} else {
		res.Rows = append(res.Rows, []string{scalar})
		res.AffectedRows = 1
	}
	return res, nil
}
