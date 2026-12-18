package store

import (
	"bufio"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const (
	maxCastDecompressBytes = 32 * 1024 * 1024 // 防 gzip 炸弹：单场录像最多解压 32MB
	maxIndexedTextBytes    = 8 * 1024 * 1024  // 单场录像最多索引 8MB 纯文本
	maxChunksPerRecording  = 4000             // 单场录像最多切 4000 块
	chunkMaxLines          = 20
	chunkMaxBytes          = 2048
	chunkMaxSpanSec        = 20.0
	maxSingleLineRunes     = 2000
)

var (
	// 匹配 OSC、CSI、字符集选择及其他 2 字节 ESC 控制序列
	castANSIStripRe = regexp.MustCompile(`\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b[()][A-Za-z0-9]|\x1b[@-Z\\-_]`)
)

// RecordingIndexMeta 描述被索引录像的归属元信息
type RecordingIndexMeta struct {
	SessionType string
	SessionID   uint
	SessionUID  string
	AgentID     string
	Host        string
	AssetName   string
	Username    string
	Protocol    string
	FileSize    int64
	RecordedAt  time.Time
}

type cleanTimedLine struct {
	Time float64
	Text string
}

// sanitizeTerminalLine 清理单行中的退格、回车覆写及残余控制字符，保留可读 UTF-8 文本
func sanitizeTerminalLine(raw string) string {
	// 1. 优先处理 \r 覆写（进度条/提示符覆盖）：取最后一个非空覆盖段
	if strings.ContainsRune(raw, '\r') {
		segs := strings.Split(raw, "\r")
		picked := ""
		for _, seg := range segs {
			if strings.TrimSpace(seg) != "" {
				picked = seg
			}
		}
		raw = picked
	}
	// 2. 模拟退格符 \x08 / \x7f
	if strings.ContainsAny(raw, "\x08\x7f") {
		buf := make([]rune, 0, len(raw))
		for _, r := range raw {
			if r == '\x08' || r == '\x7f' {
				if len(buf) > 0 {
					buf = buf[:len(buf)-1]
				}
				continue
			}
			buf = append(buf, r)
		}
		raw = string(buf)
	}
	// 3. 剔除除 \t 外的 ASCII 控制字符
	var b strings.Builder
	b.Grow(len(raw))
	runeCount := 0
	for _, r := range raw {
		if r == '\t' {
			b.WriteByte(' ')
			runeCount++
		} else if r >= 0x20 && r != 0x7f {
			b.WriteRune(r)
			runeCount++
		}
		if runeCount >= maxSingleLineRunes {
			break
		}
	}
	return strings.TrimSpace(b.String())
}

// ExtractCastChunksFromReader 从 asciinema v2 (.cast.gz 或未压缩 .cast) 流中提取去 ANSI 的时间切片
func ExtractCastChunksFromReader(r io.Reader, meta RecordingIndexMeta) ([]RecordingTextChunk, int, error) {
	if r == nil {
		return nil, 0, errors.New("nil recording reader")
	}

	br := bufio.NewReaderSize(r, 64*1024)
	magic, err := br.Peek(2)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, 0, err
	}

	var plainReader io.Reader = br
	var gz *gzip.Reader
	if len(magic) == 2 && magic[0] == 0x1f && magic[1] == 0x8b {
		gz, err = gzip.NewReader(br)
		if err != nil {
			return nil, 0, fmt.Errorf("gzip reader: %w", err)
		}
		defer gz.Close()
		plainReader = io.LimitReader(gz, maxCastDecompressBytes)
	} else {
		plainReader = io.LimitReader(br, maxCastDecompressBytes)
	}

	sc := bufio.NewScanner(plainReader)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)

	var lines []cleanTimedLine
	var curBuf strings.Builder
	var curTs float64
	hasCur := false
	totalChars := 0

	flushLine := func() {
		if !hasCur {
			curBuf.Reset()
			return
		}
		txt := sanitizeTerminalLine(curBuf.String())
		curBuf.Reset()
		hasCur = false
		if txt == "" {
			return
		}
		if totalChars+len(txt) > maxIndexedTextBytes {
			return
		}
		totalChars += len(txt)
		lines = append(lines, cleanTimedLine{Time: curTs, Text: txt})
	}

	firstLine := true
	for sc.Scan() {
		rawLine := sc.Bytes()
		if firstLine {
			firstLine = false
			// asciinema v2 header 是 JSON object {...}；若首行不是 array 则跳过
			trimmed := strings.TrimSpace(string(rawLine))
			if strings.HasPrefix(trimmed, "{") {
				continue
			}
		}
		var row []json.RawMessage
		if err := json.Unmarshal(rawLine, &row); err != nil || len(row) < 3 {
			continue
		}
		var ts float64
		var evType, payload string
		if err := json.Unmarshal(row[0], &ts); err != nil || math.IsNaN(ts) || math.IsInf(ts, 0) || ts < 0 {
			ts = 0
		}
		_ = json.Unmarshal(row[1], &evType)
		// 只索引屏幕输出 ("o")；部分录像含输入 ("i") 跳过以避免密钥回显外的内容被重复切入
		if evType != "o" {
			continue
		}
		if err := json.Unmarshal(row[2], &payload); err != nil || payload == "" {
			continue
		}

		clean := castANSIStripRe.ReplaceAllString(payload, "")
		parts := strings.Split(clean, "\n")
		for idx, part := range parts {
			if !hasCur && part != "" {
				curTs = ts
				hasCur = true
			}
			if curBuf.Len() < maxSingleLineRunes*4 {
				curBuf.WriteString(part)
			}
			if idx < len(parts)-1 {
				flushLine()
			}
		}
		if totalChars >= maxIndexedTextBytes {
			break
		}
	}
	flushLine()

	// 忽略流尾 UnexpectedEOF（录制中 .tmp 或截断的 gzip 文件尽量保留已解压出的全部有效内容）
	if scanErr := sc.Err(); scanErr != nil && !errors.Is(scanErr, io.ErrUnexpectedEOF) && !errors.Is(scanErr, io.EOF) {
		if len(lines) == 0 {
			return nil, 0, scanErr
		}
	}

	if len(lines) == 0 {
		return nil, 0, nil
	}

	now := time.Now()
	recAt := meta.RecordedAt
	if recAt.IsZero() {
		recAt = now
	}

	var chunks []RecordingTextChunk
	var contentLines []string
	var timeStrs []string
	chunkBytes := 0
	chunkStart := lines[0].Time
	chunkEnd := lines[0].Time

	flushChunk := func() {
		if len(contentLines) == 0 || len(chunks) >= maxChunksPerRecording {
			contentLines = contentLines[:0]
			timeStrs = timeStrs[:0]
			chunkBytes = 0
			return
		}
		chunks = append(chunks, RecordingTextChunk{
			SessionType: meta.SessionType,
			SessionID:   meta.SessionID,
			SessionUID:  meta.SessionUID,
			ChunkSeq:    len(chunks),
			StartSec:    math.Round(chunkStart*10) / 10,
			EndSec:      math.Round(chunkEnd*10) / 10,
			AgentID:     meta.AgentID,
			Host:        meta.Host,
			AssetName:   meta.AssetName,
			Username:    meta.Username,
			Protocol:    meta.Protocol,
			Content:     strings.Join(contentLines, "\n"),
			LineTimes:   strings.Join(timeStrs, ","),
			RecordedAt:  recAt,
			IndexedAt:   now,
		})
		contentLines = contentLines[:0]
		timeStrs = timeStrs[:0]
		chunkBytes = 0
	}

	for _, ln := range lines {
		if len(contentLines) == 0 {
			chunkStart = ln.Time
		} else if len(contentLines) >= chunkMaxLines ||
			chunkBytes+len(ln.Text) > chunkMaxBytes ||
			(ln.Time-chunkStart) > chunkMaxSpanSec {
			flushChunk()
			chunkStart = ln.Time
		}
		chunkEnd = ln.Time
		contentLines = append(contentLines, ln.Text)
		timeStrs = append(timeStrs, strconv.FormatFloat(math.Round(ln.Time*10)/10, 'f', 1, 64))
		chunkBytes += len(ln.Text) + 1
	}
	flushChunk()

	return chunks, totalChars, nil
}

// ReplaceRecordingIndex 原子替换某场录像的全文切片并更新索引状态（SQLite 触发器会自动同步 FTS5）
func (s *Store) ReplaceRecordingIndex(meta RecordingIndexMeta, chunks []RecordingTextChunk, totalChars int, indexErr error) error {
	now := time.Now()
	status := RecordingIndexStatusIndexed
	lastErr := ""
	if indexErr != nil {
		status = RecordingIndexStatusError
		lastErr = indexErr.Error()
		if len(lastErr) > 250 {
			lastErr = lastErr[:250]
		}
	} else if len(chunks) == 0 {
		status = RecordingIndexStatusEmpty
	}

	return s.db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("session_type = ? AND session_id = ?", meta.SessionType, meta.SessionID).
			Delete(&RecordingTextChunk{}).Error; err != nil {
			return err
		}
		if len(chunks) > 0 {
			if err := tx.CreateInBatches(&chunks, 100).Error; err != nil {
				return err
			}
		}
		state := RecordingIndexState{
			SessionType: meta.SessionType,
			SessionID:   meta.SessionID,
			SessionUID:  meta.SessionUID,
			FileSize:    meta.FileSize,
			ChunkCount:  len(chunks),
			CharCount:   totalChars,
			Status:      status,
			LastError:   lastErr,
			IndexedAt:   now,
		}
		return tx.Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "session_type"}, {Name: "session_id"}},
			DoUpdates: clause.AssignmentColumns([]string{"session_uid", "file_size", "chunk_count", "char_count", "status", "last_error", "indexed_at"}),
		}).Create(&state).Error
	})
}

// DeleteRecordingIndex 在录像被删除时同步清理其全文切片和索引状态
func (s *Store) DeleteRecordingIndex(sessionType string, sessionID uint) {
	if s == nil || sessionID == 0 {
		return
	}
	_ = s.db.Where("session_type = ? AND session_id = ?", sessionType, sessionID).Delete(&RecordingTextChunk{}).Error
	_ = s.db.Where("session_type = ? AND session_id = ?", sessionType, sessionID).Delete(&RecordingIndexState{}).Error
}

// MetaFromTTYSession 从 TTYSession 构建索引元信息
func MetaFromTTYSession(sess *TTYSession) RecordingIndexMeta {
	host := strings.TrimSpace(sess.Hostname)
	if host == "" {
		host = strings.TrimSpace(sess.HostIP)
	}
	if host == "" {
		host = sess.AgentID
	}
	return RecordingIndexMeta{
		SessionType: RecordingTypeTTY,
		SessionID:   sess.ID,
		SessionUID:  sess.SessionUID,
		AgentID:     sess.AgentID,
		Host:        host,
		AssetName:   sess.TTYName,
		Username:    sess.Username,
		Protocol:    "ebpf_tty",
		FileSize:    sess.FileSize,
		RecordedAt:  sess.StartedAt,
	}
}

// MetaFromSSHSession 从 SSHSession（含 WebSSH / :2222 网关 / K8s Pod Exec）构建索引元信息
func MetaFromSSHSession(sess *SSHSession) RecordingIndexMeta {
	proto := "webssh"
	uidLow := strings.ToLower(strings.TrimSpace(sess.SessionUID))
	nameLow := strings.ToLower(strings.TrimSpace(sess.AssetName))
	switch {
	case strings.HasPrefix(uidLow, "k8s-") || strings.Contains(nameLow, "[k8s]") || strings.Contains(strings.ToLower(sess.FileName), "k8s_"):
		proto = "k8s_exec"
	case strings.HasPrefix(uidLow, "gw-") || strings.Contains(strings.ToLower(sess.FileName), "gw_"):
		proto = "ssh_gateway"
	}
	user := strings.TrimSpace(sess.WebUsername)
	if user == "" {
		user = sess.RemoteUser
	}
	return RecordingIndexMeta{
		SessionType: RecordingTypeSSH,
		SessionID:   sess.ID,
		SessionUID:  sess.SessionUID,
		AgentID:     "",
		Host:        sess.Host,
		AssetName:   sess.AssetName,
		Username:    user,
		Protocol:    proto,
		FileSize:    sess.FileSize,
		RecordedAt:  sess.StartedAt,
	}
}

// IndexRecordingStream 从给定流（本地文件或 S3/MinIO 远端流）提取并落库录像全文索引
func (s *Store) IndexRecordingStream(meta RecordingIndexMeta, r io.Reader) (int, error) {
	chunks, totalChars, err := ExtractCastChunksFromReader(r, meta)
	if err != nil {
		_ = s.ReplaceRecordingIndex(meta, nil, 0, err)
		return 0, err
	}
	if err := s.ReplaceRecordingIndex(meta, chunks, totalChars, nil); err != nil {
		return 0, err
	}
	return len(chunks), nil
}

// IndexRecordingFile 直接从本地磁盘路径索引单场录像
func (s *Store) IndexRecordingFile(sessionType string, sessionID uint, filePath string) (int, error) {
	if s == nil || sessionID == 0 || strings.TrimSpace(filePath) == "" {
		return 0, nil
	}
	var meta RecordingIndexMeta
	switch sessionType {
	case RecordingTypeTTY:
		sess, err := s.GetSession(sessionID)
		if err != nil {
			return 0, err
		}
		meta = MetaFromTTYSession(sess)
	case RecordingTypeSSH:
		sess, err := s.GetSSHSessionByID(sessionID)
		if err != nil {
			return 0, err
		}
		meta = MetaFromSSHSession(sess)
	default:
		return 0, fmt.Errorf("unknown session type: %s", sessionType)
	}

	if fi, err := os.Stat(filePath); err == nil && !fi.IsDir() && fi.Size() > meta.FileSize {
		meta.FileSize = fi.Size()
	}
	f, err := os.Open(filePath)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	return s.IndexRecordingStream(meta, f)
}

// IndexRecordingFileAsync 异步索引本地已落盘录像，绝不阻塞主会话关闭路径
func (s *Store) IndexRecordingFileAsync(sessionType string, sessionID uint, filePath string) {
	if s == nil || sessionID == 0 || strings.TrimSpace(filePath) == "" {
		return
	}
	go func() {
		_, _ = s.IndexRecordingFile(sessionType, sessionID, filePath)
	}()
}

// IndexSSHSessionByUIDAsync 根据 SessionUID 异步索引 SSH / K8s 录像
func (s *Store) IndexSSHSessionByUIDAsync(sessionUID, filePath string) {
	if s == nil || strings.TrimSpace(sessionUID) == "" || strings.TrimSpace(filePath) == "" {
		return
	}
	go func() {
		sess, err := s.GetSSHSessionByUID(sessionUID)
		if err != nil || sess == nil {
			return
		}
		_, _ = s.IndexRecordingFile(RecordingTypeSSH, sess.ID, filePath)
	}()
}

// ListUnindexedTTYSessions 返回尚未建立全文索引或文件已增长的 eBPF TTY 录像列表
func (s *Store) ListUnindexedTTYSessions(limit int, forceAll bool) ([]TTYSession, error) {
	if limit <= 0 || limit > 2000 {
		limit = 200
	}
	var list []TTYSession
	if forceAll {
		err := s.db.Order("id DESC").Limit(limit).Find(&list).Error
		return list, err
	}
	err := s.db.Table("tty_sessions").
		Joins("LEFT JOIN recording_index_states ris ON ris.session_type = ? AND ris.session_id = tty_sessions.id", RecordingTypeTTY).
		Where("ris.id IS NULL OR ris.status = ? OR (tty_sessions.file_size > 0 AND ris.file_size < tty_sessions.file_size)", RecordingIndexStatusError).
		Order("tty_sessions.id DESC").
		Limit(limit).
		Find(&list).Error
	return list, err
}

// ListUnindexedSSHSessions 返回尚未建立全文索引或文件已增长的 SSH / K8s 录像列表
func (s *Store) ListUnindexedSSHSessions(limit int, forceAll bool) ([]SSHSession, error) {
	if limit <= 0 || limit > 2000 {
		limit = 200
	}
	var list []SSHSession
	if forceAll {
		err := s.db.Order("id DESC").Limit(limit).Find(&list).Error
		return list, err
	}
	err := s.db.Table("ssh_sessions").
		Joins("LEFT JOIN recording_index_states ris ON ris.session_type = ? AND ris.session_id = ssh_sessions.id", RecordingTypeSSH).
		Where("ris.id IS NULL OR ris.status = ? OR (ssh_sessions.file_size > 0 AND ris.file_size < ssh_sessions.file_size)", RecordingIndexStatusError).
		Order("ssh_sessions.id DESC").
		Limit(limit).
		Find(&list).Error
	return list, err
}
