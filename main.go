package main

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -target bpfel bpf ./bpf/tty_rec.bpf.c -- -O2 -g -Wall -Wno-missing-declarations -I./bpf

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"op-audit/internal/agentclient"
	"op-audit/internal/config"
	"op-audit/internal/rules"
	"op-audit/internal/sensor"
	"op-audit/internal/storage"
	"op-audit/internal/store"
	"op-audit/internal/web"

	"golang.org/x/sys/unix"
)

type TTYEvent struct {
	TsNs      uint64
	Type      uint32
	Pid       uint32
	LoginUID  uint32
	MntNsInum uint32
	TTYName   string
	Cols      uint16
	Rows      uint16
	Data      []byte
	Cmd       *CmdEventPayload
}

type CmdEventPayload struct {
	RuleID   string
	Binary   string
	Target   string
	Action   uint8
	Severity uint8
	Source   uint8
}

func cString(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		return string(b[:i])
	}
	return string(b)
}

func parseEvent(raw []byte, ev *TTYEvent) error {
	if len(raw) < rules.HeaderSize {
		return fmt.Errorf("sample too short: %d", len(raw))
	}
	ev.TsNs = binary.LittleEndian.Uint64(raw[0:8])
	ev.Type = binary.LittleEndian.Uint32(raw[8:12])
	ev.Pid = binary.LittleEndian.Uint32(raw[12:16])
	ev.LoginUID = binary.LittleEndian.Uint32(raw[16:20])
	ev.MntNsInum = binary.LittleEndian.Uint32(raw[20:24])
	ev.TTYName = cString(raw[24:56])
	ev.Cols = binary.LittleEndian.Uint16(raw[56:58])
	ev.Rows = binary.LittleEndian.Uint16(raw[58:60])

	dataLen := binary.LittleEndian.Uint32(raw[60:64])
	if dataLen > rules.MaxChunkSize {
		dataLen = rules.MaxChunkSize
	}
	if int(rules.HeaderSize+dataLen) <= len(raw) {
		ev.Data = raw[rules.HeaderSize : rules.HeaderSize+dataLen]
	} else {
		ev.Data = nil
	}
	return nil
}

func parseCmdEventPayload(data []byte) (CmdEventPayload, error) {
	if len(data) < rules.CmdEventPayloadSize {
		return CmdEventPayload{}, fmt.Errorf("cmd payload too short: %d", len(data))
	}
	return CmdEventPayload{
		RuleID:   cString(data[0:24]),
		Binary:   cString(data[24:56]),
		Target:   cString(data[56:120]),
		Action:   data[120],
		Severity: data[121],
		Source:   data[122],
	}, nil
}

func splitUTF8Tail(data []byte) (complete, pending []byte) {
	n := len(data)
	if n == 0 {
		return nil, nil
	}
	if data[n-1] < 0x80 {
		return data, nil
	}
	start := n - 1
	for start > 0 && start > n-4 && (data[start]&0xC0) == 0x80 {
		start--
	}
	if !utf8.FullRune(data[start:]) {
		return data[:start], data[start:]
	}
	return data, nil
}

type Session struct {
	dbID           uint
	sessionUID     string
	key            string
	mntNsInum      uint32
	ttyName        string
	loginUID       uint32
	username       string
	tmpPath        string
	finalPath      string
	file           *os.File
	bufWriter      *bufio.Writer
	gzWriter       *gzip.Writer
	startNs        uint64
	lastEventNs    uint64
	startedAt      time.Time
	lastActive     time.Time
	dirty          bool
	utf8Pending    []byte
	scratchBuf     []byte
	outputBytes    int64
	blockedCount   int
	alertCount     int
	truncatedCount int
}

func uniqueSessionPaths(dir, key string, ts int64) (finalPath, tmpPath string) {
	base := fmt.Sprintf("%s_%d.cast.gz", key, ts)
	finalPath = filepath.Join(dir, base)
	tmpPath = finalPath + ".tmp"
	for seq := 1; seq < 1000; seq++ {
		_, errFinal := os.Stat(finalPath)
		_, errTmp := os.Stat(tmpPath)
		if os.IsNotExist(errFinal) && os.IsNotExist(errTmp) {
			return finalPath, tmpPath
		}
		base = fmt.Sprintf("%s_%d_%d.cast.gz", key, ts, seq)
		finalPath = filepath.Join(dir, base)
		tmpPath = finalPath + ".tmp"
	}
	return finalPath, tmpPath
}

func newSession(dir, key string, startNs uint64, mntNs uint32, ttyName string, loginUID uint32) (*Session, error) {
	now := time.Now()
	ts := now.Unix()
	finalPath, tmpPath := uniqueSessionPaths(dir, key, ts)

	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0640)
	if err != nil {
		return nil, err
	}

	bw := bufio.NewWriterSize(f, 32*1024)
	gw, err := gzip.NewWriterLevel(bw, gzip.BestSpeed)
	if err != nil {
		f.Close()
		os.Remove(tmpPath)
		return nil, err
	}

	header := fmt.Sprintf(
		`{"version":2,"width":120,"height":40,"timestamp":%d,"env":{"TERM":"xterm-256color"},"title":"uid=%d"}`+"\n",
		ts, loginUID,
	)
	if _, err := gw.Write([]byte(header)); err != nil {
		gw.Close()
		f.Close()
		os.Remove(tmpPath)
		return nil, err
	}

	return &Session{
		key:         key,
		mntNsInum:   mntNs,
		ttyName:     ttyName,
		loginUID:    loginUID,
		tmpPath:     tmpPath,
		finalPath:   finalPath,
		file:        f,
		bufWriter:   bw,
		gzWriter:    gw,
		startNs:     startNs,
		lastEventNs: startNs,
		startedAt:   now,
		lastActive:  now,
		dirty:       true,
		scratchBuf:  make([]byte, 0, rules.MaxChunkSize+4),
	}, nil
}

func (s *Session) advanceTimestamp(tsNs uint64) uint64 {
	if tsNs > s.lastEventNs {
		s.lastEventNs = tsNs
	}
	return s.lastEventNs
}

func (s *Session) relSec(tsNs uint64) float64 {
	if tsNs > s.startNs {
		return float64(tsNs-s.startNs) / 1e9
	}
	return 0
}

func (s *Session) durationSec() float64 {
	return s.relSec(s.lastEventNs)
}

func (s *Session) WriteOutput(tsNs uint64, chunk []byte) {
	s.lastActive = time.Now()
	if len(chunk) == 0 {
		return
	}
	tsNs = s.advanceTimestamp(tsNs)

	var data []byte
	if len(s.utf8Pending) > 0 {
		s.scratchBuf = append(s.scratchBuf[:0], s.utf8Pending...)
		s.scratchBuf = append(s.scratchBuf, chunk...)
		data = s.scratchBuf
	} else {
		data = chunk
	}

	complete, pending := splitUTF8Tail(data)
	s.utf8Pending = append(s.utf8Pending[:0], pending...)

	if len(complete) > 0 {
		s.outputBytes += int64(len(complete))
		s.writeCastLine(tsNs, "o", string(complete))
	}
}

func (s *Session) WriteResize(tsNs uint64, cols, rows uint16) {
	s.lastActive = time.Now()
	tsNs = s.advanceTimestamp(tsNs)
	s.writeCastLine(tsNs, "r", fmt.Sprintf("%dx%d", cols, rows))
}

func (s *Session) WriteTruncated(tsNs uint64) {
	s.lastActive = time.Now()
	tsNs = s.advanceTimestamp(tsNs)
	s.truncatedCount++
	s.utf8Pending = s.utf8Pending[:0]
	s.writeCastLine(tsNs, "o", "\r\n\x1b[31m[audit: output truncated due to rate limit or chunk cap]\x1b[0m\r\n")
}

func (s *Session) WriteCmdEvent(tsNs uint64, payload CmdEventPayload) {
	s.lastActive = time.Now()
	tsNs = s.advanceTimestamp(tsNs)
	sev := rules.SeverityString(payload.Severity)
	src := rules.SourceString(payload.Source, payload.Action)
	var msg string
	if payload.Action == rules.ActionKill {
		s.blockedCount++
		if payload.Target != "" {
			msg = fmt.Sprintf("\r\n\x1b[41;37m[SECURITY BLOCKED] [%s/%s|%s] Dangerous '%s' on '%s' blocked by eBPF!\x1b[0m\r\n",
				payload.RuleID, sev, src, payload.Binary, payload.Target)
		} else {
			msg = fmt.Sprintf("\r\n\x1b[41;37m[SECURITY BLOCKED] [%s/%s|%s] Dangerous '%s' blocked by eBPF!\x1b[0m\r\n",
				payload.RuleID, sev, src, payload.Binary)
		}
	} else {
		s.alertCount++
		if payload.Target != "" {
			msg = fmt.Sprintf("\r\n\x1b[43;30m[SECURITY ALERT] [%s/%s|%s] High-risk '%s' on '%s' detected by eBPF!\x1b[0m\r\n",
				payload.RuleID, sev, src, payload.Binary, payload.Target)
		} else {
			msg = fmt.Sprintf("\r\n\x1b[43;30m[SECURITY ALERT] [%s/%s|%s] High-risk '%s' detected by eBPF!\x1b[0m\r\n",
				payload.RuleID, sev, src, payload.Binary)
		}
	}
	s.writeCastLine(tsNs, "o", msg)
}

func (s *Session) writeCastLine(tsNs uint64, evType, payload string) {
	relSec := s.relSec(tsNs)

	encodedPayload, err := json.Marshal(payload)
	if err != nil {
		return
	}

	var line []byte
	line = append(line, '[')
	line = strconv.AppendFloat(line, relSec, 'f', 6, 64)
	line = append(line, `,"`...)
	line = append(line, evType...)
	line = append(line, `",`...)
	line = append(line, encodedPayload...)
	line = append(line, "]\n"...)

	_, _ = s.gzWriter.Write(line)
	s.dirty = true
}

func (s *Session) Flush() {
	if !s.dirty {
		return
	}
	_ = s.gzWriter.Flush()
	_ = s.bufWriter.Flush()
	s.dirty = false
}

func (s *Session) currentFileSize() int64 {
	if st, err := os.Stat(s.finalPath); err == nil {
		return st.Size()
	}
	if st, err := os.Stat(s.tmpPath); err == nil {
		return st.Size()
	}
	return 0
}

func (s *Session) CloseAndArchive() error {
	if len(s.utf8Pending) > 0 {
		s.writeCastLine(s.lastEventNs, "o", string(s.utf8Pending))
		s.utf8Pending = nil
	}
	err1 := s.gzWriter.Close()
	err2 := s.bufWriter.Flush()
	err3 := s.file.Close()

	var renameErr error
	if err1 == nil && err2 == nil && err3 == nil {
		if err := os.Rename(s.tmpPath, s.finalPath); err != nil {
			renameErr = fmt.Errorf("rename %s -> %s: %w", s.tmpPath, s.finalPath, err)
		}
	}
	return errors.Join(err1, err2, err3, renameErr)
}

type SessionManager struct {
	mu               sync.Mutex
	dir              string
	idleTimeout      time.Duration
	recordingEnabled bool
	injectTTYBanner  bool
	logNonTTYBlocks  bool
	agentID          string
	hostname         string
	store            *store.Store
	storageMgr       *storage.Manager
	remote           *agentclient.Client
	onAuditEvent     func(*store.AuditEvent)
	uidCache         sync.Map
	sessions         map[string]*Session
}

func NewSessionManager(dir string, idleTimeout time.Duration, recordingEnabled, injectBanner, logNonTTY bool, st *store.Store, remote *agentclient.Client) *SessionManager {
	host, _ := os.Hostname()
	if host == "" {
		host = "localhost"
	}
	aid := "local"
	if remote != nil {
		aid = remote.AgentID()
		host = remote.Hostname()
	}
	return &SessionManager{
		dir:              dir,
		idleTimeout:      idleTimeout,
		recordingEnabled: recordingEnabled,
		injectTTYBanner:  injectBanner,
		logNonTTYBlocks:  logNonTTY,
		agentID:          aid,
		hostname:         host,
		store:            st,
		remote:           remote,
		sessions:         make(map[string]*Session),
	}
}

func (m *SessionManager) resolveLocalUser(uid uint32) string {
	if uid == 0xffffffff {
		return "unset"
	}
	if v, ok := m.uidCache.Load(uid); ok {
		return v.(string)
	}
	name := fmt.Sprintf("uid:%d", uid)
	if u, err := user.LookupId(strconv.FormatUint(uint64(uid), 10)); err == nil && u.Username != "" {
		name = u.Username
	}
	m.uidCache.Store(uid, name)
	return name
}

func (m *SessionManager) UpdateConfig(recordingEnabled, injectBanner, logNonTTY bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.recordingEnabled = recordingEnabled
	m.injectTTYBanner = injectBanner
	m.logNonTTYBlocks = logNonTTY
}

func (m *SessionManager) ActiveCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.sessions)
}

func (m *SessionManager) FlushSessionByKey(key string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if sess, ok := m.sessions[key]; ok {
		sess.Flush()
	}
}

func (m *SessionManager) createAndTrackSession(sessKey string, ev *TTYEvent) (*Session, error) {
	sess, err := newSession(m.dir, sessKey, ev.TsNs, ev.MntNsInum, ev.TTYName, ev.LoginUID)
	if err != nil {
		return nil, err
	}
	fileName := filepath.Base(sess.finalPath)
	sess.sessionUID = fmt.Sprintf("%s:%s", m.agentID, fileName)
	sess.username = m.resolveLocalUser(ev.LoginUID)

	rec := store.TTYSession{
		SessionUID: sess.sessionUID,
		AgentID:    m.agentID,
		Hostname:   m.hostname,
		SessionKey: sessKey,
		MntNsInum:  ev.MntNsInum,
		TTYName:    ev.TTYName,
		LoginUID:   ev.LoginUID,
		Username:   sess.username,
		FileName:   fileName,
		FilePath:   sess.finalPath,
		Status:     store.SessionStatusActive,
		StartedAt:  sess.startedAt,
	}
	if m.store != nil {
		if err := m.store.CreateSession(&rec); err == nil {
			sess.dbID = rec.ID
		} else {
			log.Printf("[DB WARN] create tty_session failed: %v", err)
		}
	}
	if m.remote != nil {
		m.remote.EnqueueSessionUpsert(rec)
	}
	m.sessions[sessKey] = sess
	log.Printf("[START] session=%s file=%s", sessKey, fileName)
	return sess, nil
}

// HandleSensorEvent 接收跨平台 HostSensor（Linux eBPF / FreeBSD OpenBSM+snp / BSD PTY Bridge）上报的统一事件
func (m *SessionManager) HandleSensorEvent(ev *sensor.Event) {
	if ev == nil {
		return
	}
	mappedType := ev.Type
	if mappedType == sensor.EventVFSBlock {
		mappedType = rules.EventCmdBlocked
	} else if mappedType == sensor.EventVFSAlert {
		mappedType = rules.EventCmdAlert
	}
	ttyEv := TTYEvent{
		TsNs:      ev.TsNs,
		Type:      mappedType,
		Pid:       ev.Pid,
		LoginUID:  ev.LoginUID,
		MntNsInum: ev.MntNsInum,
		TTYName:   ev.TTYName,
		Cols:      ev.Cols,
		Rows:      ev.Rows,
		Data:      ev.Data,
	}
	if ev.Cmd != nil {
		ttyEv.Cmd = &CmdEventPayload{
			RuleID:   ev.Cmd.RuleID,
			Binary:   ev.Cmd.Binary,
			Target:   ev.Cmd.Target,
			Action:   ev.Cmd.Action,
			Severity: ev.Cmd.Severity,
			Source:   ev.Cmd.Source,
		}
	}
	m.HandleEvent(&ttyEv)
}

func (m *SessionManager) HandleEvent(ev *TTYEvent) {
	m.mu.Lock()
	defer m.mu.Unlock()

	sessKey := fmt.Sprintf("%d_%s_%d", ev.MntNsInum, ev.TTYName, ev.LoginUID)

	if ev.Type == rules.EventCmdBlocked || ev.Type == rules.EventCmdAlert {
		var payload CmdEventPayload
		if ev.Cmd != nil {
			payload = *ev.Cmd
		} else {
			var err error
			payload, err = parseCmdEventPayload(ev.Data)
			if err != nil {
				log.Printf("[WARN] invalid cmd event payload: %v", err)
				return
			}
		}
		evTypeStr := "ALERT"
		if ev.Type == rules.EventCmdBlocked {
			evTypeStr = "BLOCKED"
		}
		srcStr := rules.SourceString(payload.Source, payload.Action)
		sevStr := rules.SeverityString(payload.Severity)

		if ev.TTYName != "non-tty" || m.logNonTTYBlocks {
			log.Printf("[%s] source=%s rule=%s severity=%s pid=%d loginuid=%d mnt_ns=%d tty=%s bin=%q target=%q",
				evTypeStr, srcStr, payload.RuleID, sevStr,
				ev.Pid, ev.LoginUID, ev.MntNsInum, ev.TTYName, payload.Binary, payload.Target)
		}

		var sess *Session
		if ev.TTYName != "non-tty" {
			var ok bool
			sess, ok = m.sessions[sessKey]
			if !ok && m.injectTTYBanner && m.recordingEnabled {
				var err error
				sess, err = m.createAndTrackSession(sessKey, ev)
				if err != nil {
					log.Printf("create session %s failed: %v", sessKey, err)
				}
			}
			if sess != nil && m.injectTTYBanner {
				sess.WriteCmdEvent(ev.TsNs, payload)
			} else if sess != nil {
				if payload.Action == rules.ActionKill {
					sess.blockedCount++
				} else {
					sess.alertCount++
				}
			}
			// 立即同步会话阻断/告警计数至中心 Server 与本地 DB
			if sess != nil {
				if m.store != nil && sess.dbID > 0 {
					_ = m.store.UpdateSessionProgress(
						sess.dbID, sess.currentFileSize(),
						sess.durationSec(), sess.outputBytes,
						sess.blockedCount, sess.alertCount, sess.truncatedCount,
					)
				}
				if m.remote != nil {
					m.remote.EnqueueSessionUpsert(store.TTYSession{
						SessionUID:     sess.sessionUID,
						SessionKey:     sess.key,
						MntNsInum:      sess.mntNsInum,
						TTYName:        sess.ttyName,
						LoginUID:       sess.loginUID,
						Username:       sess.username,
						FileName:       filepath.Base(sess.finalPath),
						FileSize:       sess.currentFileSize(),
						Status:         store.SessionStatusActive,
						StartedAt:      sess.startedAt,
						DurationSec:    sess.durationSec(),
						OutputBytes:    sess.outputBytes,
						BlockedCount:   sess.blockedCount,
						AlertCount:     sess.alertCount,
						TruncatedCount: sess.truncatedCount,
					})
				}
			}
		}

		var sidPtr *uint
		var sessUID string
		var rel float64
		if sess != nil {
			if sess.dbID > 0 {
				id := sess.dbID
				sidPtr = &id
			}
			sessUID = sess.sessionUID
			rel = sess.relSec(ev.TsNs)
		}

		rnd, _ := store.RandomHex(6)
		auditEv := store.AuditEvent{
			EventUID:   fmt.Sprintf("%s-%d-%s", m.agentID, time.Now().UnixNano(), rnd),
			AgentID:    m.agentID,
			Hostname:   m.hostname,
			EventType:  evTypeStr,
			Source:     srcStr,
			RuleID:     payload.RuleID,
			Severity:   sevStr,
			Action:     rules.ActionString(payload.Action),
			Pid:        ev.Pid,
			LoginUID:   ev.LoginUID,
			Username:   m.resolveLocalUser(ev.LoginUID),
			MntNsInum:  ev.MntNsInum,
			TTYName:    ev.TTYName,
			Binary:     payload.Binary,
			Target:     payload.Target,
			SessionKey: sessKey,
			SessionUID: sessUID,
			SessionID:  sidPtr,
			RelSec:     rel,
			Status:     store.EventStatusOpen,
			OccurredAt: time.Now(),
		}
		if m.store != nil {
			_ = m.store.CreateAuditEvent(&auditEv)
		}
		if m.onAuditEvent != nil {
			m.onAuditEvent(&auditEv)
		}
		if m.remote != nil {
			m.remote.EnqueueEvent(auditEv)
		}
		return
	}

	if !m.recordingEnabled {
		return
	}

	sess, ok := m.sessions[sessKey]
	if !ok {
		var err error
		sess, err = m.createAndTrackSession(sessKey, ev)
		if err != nil {
			log.Printf("create session %s failed: %v", sessKey, err)
			return
		}
	}

	switch ev.Type {
	case rules.EventTTYWrite:
		sess.WriteOutput(ev.TsNs, ev.Data)
	case rules.EventTTYResize:
		sess.WriteResize(ev.TsNs, ev.Cols, ev.Rows)
	case rules.EventTruncated:
		sess.WriteTruncated(ev.TsNs)
		var sidPtr *uint
		if sess.dbID > 0 {
			id := sess.dbID
			sidPtr = &id
		}
		rnd, _ := store.RandomHex(6)
		truncEv := store.AuditEvent{
			EventUID:   fmt.Sprintf("%s-%d-%s", m.agentID, time.Now().UnixNano(), rnd),
			AgentID:    m.agentID,
			Hostname:   m.hostname,
			EventType:  "TRUNCATED",
			Source:     "fentry:pty_write",
			RuleID:     "RATE-LIMIT",
			Severity:   "LOW",
			Action:     "TRUNCATE",
			Pid:        ev.Pid,
			LoginUID:   ev.LoginUID,
			Username:   m.resolveLocalUser(ev.LoginUID),
			MntNsInum:  ev.MntNsInum,
			TTYName:    ev.TTYName,
			SessionKey: sessKey,
			SessionUID: sess.sessionUID,
			SessionID:  sidPtr,
			RelSec:     sess.relSec(ev.TsNs),
			Status:     store.EventStatusAcknowledged,
			OccurredAt: time.Now(),
		}
		if m.store != nil {
			_ = m.store.CreateAuditEvent(&truncEv)
		}
		if m.remote != nil {
			m.remote.EnqueueEvent(truncEv)
		}
	}
}

func (m *SessionManager) StartReaper(ctx context.Context, checkInterval time.Duration) {
	ticker := time.NewTicker(checkInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.reapAndFlush()
		}
	}
}

func (m *SessionManager) archiveSessionLocked(key string, sess *Session, prefix string) {
	if err := sess.CloseAndArchive(); err != nil {
		log.Printf("[%s ERR] session=%s err=%v", prefix, key, err)
	} else {
		log.Printf("[%s] session=%s file=%s", prefix, key, filepath.Base(sess.finalPath))
	}
	now := time.Now()
	size := sess.currentFileSize()
	if m.store != nil && sess.dbID > 0 {
		_ = m.store.MarkSessionArchived(
			sess.dbID, sess.finalPath, size,
			sess.durationSec(), sess.outputBytes,
			sess.blockedCount, sess.alertCount, sess.truncatedCount, now,
		)
	}
	if sess.finalPath != "" {
		monthDir := sess.startedAt.Format("2006-01")
		if monthDir == "" || strings.HasPrefix(monthDir, "0001") {
			monthDir = now.Format("2006-01")
		}
		finalPath := sess.finalPath
		dbID := sess.dbID
		sessUID := sess.sessionUID
		go func() {
			if m.store != nil && dbID > 0 {
				_, _ = m.store.IndexRecordingFile(store.RecordingTypeTTY, dbID, finalPath)
			}
			if m.storageMgr != nil && m.storageMgr.IsS3Enabled() {
				relKey := fmt.Sprintf("tty/%s/%s/%s", m.agentID, monthDir, filepath.Base(finalPath))
				m.storageMgr.EnqueueArchive(storage.ArchiveJob{
					ObjectKey: relKey,
					LocalPath: finalPath,
					OnArchived: func(fullKey string, fSize int64, _ string) {
						if m.store != nil {
							if sessUID != "" {
								_ = m.store.UpdateSessionStorageByUID(sessUID, store.StorageBackendS3, fullKey, fSize)
							} else if dbID > 0 {
								_ = m.store.UpdateSessionStorage(dbID, store.StorageBackendS3, fullKey, fSize)
							}
						}
					},
				})
			}
		}()
	}
	if m.remote != nil {
		m.remote.EnqueueSessionUpsert(store.TTYSession{
			SessionUID:     sess.sessionUID,
			SessionKey:     sess.key,
			MntNsInum:      sess.mntNsInum,
			TTYName:        sess.ttyName,
			LoginUID:       sess.loginUID,
			Username:       sess.username,
			FileName:       filepath.Base(sess.finalPath),
			FileSize:       size,
			Status:         store.SessionStatusArchived,
			StartedAt:      sess.startedAt,
			EndedAt:        &now,
			DurationSec:    sess.durationSec(),
			OutputBytes:    sess.outputBytes,
			BlockedCount:   sess.blockedCount,
			AlertCount:     sess.alertCount,
			TruncatedCount: sess.truncatedCount,
		})
		m.remote.EnqueueRecordingUpload(sess.sessionUID, sess.finalPath)
	}
	delete(m.sessions, key)
}

func (m *SessionManager) reapAndFlush() {
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()

	for key, sess := range m.sessions {
		if now.Sub(sess.lastActive) >= m.idleTimeout {
			m.archiveSessionLocked(key, sess, "ARCHIVE")
		} else {
			sess.Flush()
			size := sess.currentFileSize()
			if m.store != nil && sess.dbID > 0 {
				_ = m.store.UpdateSessionProgress(
					sess.dbID, size,
					sess.durationSec(), sess.outputBytes,
					sess.blockedCount, sess.alertCount, sess.truncatedCount,
				)
			}
			if m.remote != nil {
				m.remote.EnqueueSessionUpsert(store.TTYSession{
					SessionUID:     sess.sessionUID,
					SessionKey:     sess.key,
					MntNsInum:      sess.mntNsInum,
					TTYName:        sess.ttyName,
					LoginUID:       sess.loginUID,
					Username:       sess.username,
					FileName:       filepath.Base(sess.finalPath),
					FileSize:       size,
					Status:         store.SessionStatusActive,
					StartedAt:      sess.startedAt,
					DurationSec:    sess.durationSec(),
					OutputBytes:    sess.outputBytes,
					BlockedCount:   sess.blockedCount,
					AlertCount:     sess.alertCount,
					TruncatedCount: sess.truncatedCount,
				})
			}
		}
	}
}

func (m *SessionManager) CloseAll() {
	m.mu.Lock()
	defer m.mu.Unlock()

	for key, sess := range m.sessions {
		m.archiveSessionLocked(key, sess, "SHUTDOWN ARCHIVE")
	}
}

func envOrDefault(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func main() {
	configShort := flag.String("c", "", "path to runtime config file (.conf or .yaml); CLI flags override config values")
	configLong := flag.String("config", "", "alias for -c (path to runtime config file)")
	modeFlag := flag.String("mode", "all-in-one", "run mode: all-in-one | server | agent | pty-wrapper | print-bsd-setup")
	rulesPath := flag.String("rules", "./rules.yaml", "path to YAML audit & blocking rules file")
	lsmModeFlag := flag.String("lsm-mode", "", "override LSM mode: auto | enforce | disabled")
	dbTypeFlag := flag.String("db-type", envOrDefault("OP_AUDIT_DB_TYPE", "sqlite"), "database engine: sqlite (default) | mysql")
	dbPath := flag.String("db", "./audit.db", "path to SQLite database file (when -db-type=sqlite)")
	dbDSN := flag.String("db-dsn", envOrDefault("OP_AUDIT_DB_DSN", ""), "optional full MySQL DSN override (when -db-type=mysql)")
	dbHost := flag.String("db-host", envOrDefault("OP_AUDIT_DB_HOST", "127.0.0.1"), "MySQL host (when -db-type=mysql)")
	dbPort := flag.Int("db-port", 3306, "MySQL port (when -db-type=mysql)")
	dbUser := flag.String("db-user", envOrDefault("OP_AUDIT_DB_USER", "root"), "MySQL username (when -db-type=mysql)")
	dbPass := flag.String("db-pass", envOrDefault("OP_AUDIT_DB_PASS", ""), "MySQL password (when -db-type=mysql)")
	dbName := flag.String("db-name", envOrDefault("OP_AUDIT_DB_NAME", "op_audit"), "MySQL database name (when -db-type=mysql)")
	dbTLS := flag.String("db-tls", envOrDefault("OP_AUDIT_DB_TLS", "preferred"), "MySQL TLS mode: false | preferred | true | skip-verify")
	recordsOverride := flag.String("records", "", "override recording output directory")
	storageBackend := flag.String("storage-backend", envOrDefault("OP_AUDIT_STORAGE_BACKEND", "local"), "recording archive backend: local (default) | s3")
	s3Endpoint := flag.String("s3-endpoint", envOrDefault("OP_AUDIT_S3_ENDPOINT", ""), "S3/MinIO endpoint (e.g. 127.0.0.1:9000 or s3.amazonaws.com)")
	s3Region := flag.String("s3-region", envOrDefault("OP_AUDIT_S3_REGION", "us-east-1"), "S3 region")
	s3Bucket := flag.String("s3-bucket", envOrDefault("OP_AUDIT_S3_BUCKET", ""), "S3/MinIO bucket name for archived recordings")
	s3Prefix := flag.String("s3-prefix", envOrDefault("OP_AUDIT_S3_PREFIX", "recordings"), "S3 object key prefix")
	s3AccessKey := flag.String("s3-access-key", envOrDefault("OP_AUDIT_S3_ACCESS_KEY", ""), "S3/MinIO access key ID")
	s3SecretKey := flag.String("s3-secret-key", envOrDefault("OP_AUDIT_S3_SECRET_KEY", ""), "S3/MinIO secret access key")
	s3UseSSL := flag.Bool("s3-use-ssl", false, "enable HTTPS for S3/MinIO endpoint")
	s3PathStyle := flag.Bool("s3-path-style", true, "use path-style S3 addressing (required for MinIO)")
	s3AutoCreate := flag.Bool("s3-auto-create", true, "auto-create S3 bucket on startup if missing")
	s3DeleteLocal := flag.Bool("s3-delete-local", false, "delete local .cast.gz cache after verified S3 archive")
	webAddr := flag.String("web-addr", ":8080", "Web management console listen address (empty to disable in all-in-one)")
	sshGatewayAddr := flag.String("ssh-gateway-addr", envOrDefault("OP_AUDIT_SSH_GATEWAY_ADDR", ":2222"), "native SSH proxy bastion listen address (e.g. :2222, empty to disable)")
	guacdAddr := flag.String("guacd-addr", envOrDefault("OP_AUDIT_GUACD_ADDR", "127.0.0.1:4822"), "optional Apache Guacamole guacd address for Windows RDP proxy (Plan A)")
	webOnly := flag.Bool("web-only", false, "alias for -mode=server (standalone Web console + SQLite without eBPF)")
	webDistDir := flag.String("web-dist", "", "optional filesystem directory for frontend static assets (dev mode)")
	seedDemo := flag.Bool("seed-demo", false, "seed playable multi-host demo recordings & agents when DB is empty")
	adminPass := flag.String("admin-pass", envOrDefault("OP_AUDIT_ADMIN_PASS", "Admin@123456"), "initial admin password on first boot")
	viewerPass := flag.String("viewer-pass", envOrDefault("OP_AUDIT_VIEWER_PASS", "Viewer@123456"), "initial viewer password on first boot")
	jwtSecretFlag := flag.String("jwt-secret", envOrDefault("OP_AUDIT_JWT_SECRET", ""), "JWT signing secret (auto-generated in SQLite if empty)")
	metricsTokenFlag := flag.String("metrics-token", envOrDefault("OP_AUDIT_METRICS_TOKEN", ""), "optional Bearer token for Prometheus /metrics scraping (loopback or JWT allowed if empty)")
	enrollTokenFlag := flag.String("enroll-token", envOrDefault("OP_AUDIT_ENROLL_TOKEN", ""), "cluster enrollment token for Agent registration")

	// Agent 远程上报模式专用参数 (-mode=agent)
	serverURL := flag.String("server-url", envOrDefault("OP_AUDIT_SERVER_URL", ""), "central management server URL (required for -mode=agent)")
	agentIDFlag := flag.String("agent-id", envOrDefault("OP_AUDIT_AGENT_ID", ""), "unique agent ID (auto-derived from machine-id if empty)")
	groupName := flag.String("group", envOrDefault("OP_AUDIT_GROUP", "default"), "agent host group name")
	spoolDir := flag.String("spool-dir", "./spool", "local offline spool directory for agent mode")
	keepLocalRecords := flag.Bool("keep-local-records", true, "keep local .cast.gz after uploading to central server")
	tlsSkipVerify := flag.Bool("tls-skip-verify", false, "skip TLS certificate verification when connecting to server")
	caCertPath := flag.String("ca-cert", "", "optional custom CA certificate PEM file for server TLS")
	heartbeatSec := flag.Int("heartbeat-sec", 15, "agent heartbeat interval in seconds")

	// BSD L1+L2 跨平台传感器专用参数 (FreeBSD OpenBSM / snp(4) / ForceCommand PTY / pf(4))
	bsdAuditPipe := flag.String("bsd-auditpipe", envOrDefault("OP_AUDIT_BSD_AUDITPIPE", "/dev/auditpipe"), "FreeBSD OpenBSM auditpipe device path")
	bsdEnableSnp := flag.Bool("bsd-snp", true, "enable FreeBSD snp(4) kernel TTY snoop recording (requires kldload snp)")
	bsdEnableKill := flag.Bool("bsd-kill", false, "enable FreeBSD async SIGKILL on BLOCK rule match from /dev/auditpipe")
	ptySocketPath := flag.String("pty-socket", envOrDefault("OP_AUDIT_PTY_SOCKET", ""), "local Unix socket path for sshd ForceCommand pty-wrapper bridge")
	bastionIPs := flag.String("bastion-ips", "", "comma-separated bastion IPs/CIDRs for -mode=print-bsd-setup pf(4) hardening")
	sshPortFlag := flag.Int("ssh-port", 22, "host sshd port for -mode=print-bsd-setup pf(4) rules")
	pfIfaceFlag := flag.String("pf-iface", "", "optional external network interface name for -mode=print-bsd-setup pf(4) rules")
	flag.Parse()

	cfgFile := strings.TrimSpace(*configShort)
	if cfgFile == "" {
		cfgFile = strings.TrimSpace(*configLong)
	}
	if cfgFile != "" {
		if err := config.ApplyToFlagSet(flag.CommandLine, cfgFile); err != nil {
			log.Fatalf("load runtime config %s: %v", cfgFile, err)
		}
		log.Printf("[CONFIG] loaded runtime config from %s", cfgFile)
	}

	mode := strings.ToLower(strings.TrimSpace(*modeFlag))
	if *webOnly {
		mode = "server"
	}
	switch mode {
	case "all-in-one", "server", "agent", "pty-wrapper", "print-bsd-setup":
	default:
		log.Fatalf("invalid -mode %q: must be all-in-one, server, agent, pty-wrapper, or print-bsd-setup", mode)
	}

	// ==================== 辅助模式：输出 BSD pf(4) + sshd ForceCommand 加固配置 ====================
	if mode == "print-bsd-setup" {
		pfRules, err := sensor.GeneratePFRules(sensor.PFConfig{
			BastionCIDRs: []string{*bastionIPs},
			SSHPort:      *sshPortFlag,
			ExtInterface: *pfIfaceFlag,
		})
		if err != nil {
			log.Fatalf("generate pf(4) rules: %v", err)
		}
		sock := strings.TrimSpace(*ptySocketPath)
		if sock == "" {
			sock = filepath.Join(*spoolDir, "pty.sock")
		}
		fmt.Println(pfRules)
		fmt.Println(sensor.GenerateForceCommandSnippet("/usr/local/bin/op-audit", *rulesPath, *recordsOverride, *spoolDir, sock))
		return
	}

	// ==================== L1 模式：sshd ForceCommand 同步命令拦截与 PTY 录像包装器 ====================
	if mode == "pty-wrapper" {
		sock := strings.TrimSpace(*ptySocketPath)
		if sock == "" {
			sock = filepath.Join(*spoolDir, "pty.sock")
		}
		recDir := strings.TrimSpace(*recordsOverride)
		if recDir == "" {
			recDir = "./records"
		}
		code := sensor.RunPTYWrapper(sensor.PTYWrapperOptions{
			RulesPath:  *rulesPath,
			RecordsDir: recDir,
			SpoolDir:   *spoolDir,
			SocketPath: sock,
		})
		os.Exit(code)
	}

	startedAt := time.Now()

	cfg, err := rules.LoadConfig(*rulesPath)
	if err != nil {
		log.Fatalf("load rules %s: %v", *rulesPath, err)
	}
	rawRulesBytes, _ := os.ReadFile(*rulesPath)

	outDir := cfg.Recording.OutputDir
	if strings.TrimSpace(*recordsOverride) != "" {
		outDir = strings.TrimSpace(*recordsOverride)
	}
	if outDir == "" {
		outDir = "./records"
	}
	if err := os.MkdirAll(outDir, 0750); err != nil {
		log.Fatalf("mkdir %s: %v", outDir, err)
	}

	_, kernelLSMList, _ := rules.DetectBPFLSM("/sys/kernel/security/lsm")

	// ==================== 初始化中心数据库与对象存储 (server & all-in-one 模式) ====================
	var dbStore *store.Store
	var storageMgr *storage.Manager
	var jwtSecret string
	if mode == "server" || mode == "all-in-one" {
		dbStore, err = store.OpenWithConfig(store.DBConfig{
			Driver:   *dbTypeFlag,
			Path:     *dbPath,
			DSN:      *dbDSN,
			Host:     *dbHost,
			Port:     *dbPort,
			User:     *dbUser,
			Password: *dbPass,
			Database: *dbName,
			TLS:      *dbTLS,
		})
		if err != nil {
			log.Fatalf("open database (%s): %v", *dbTypeFlag, err)
		}
		defer dbStore.Close()
		log.Printf("[DB] connected (%s: %s)", dbStore.DBDriver(), dbStore.DBSummary())

		storageMgr, err = storage.NewManager(storage.Config{
			Backend:          *storageBackend,
			LocalDir:         outDir,
			S3Endpoint:       *s3Endpoint,
			S3Region:         *s3Region,
			S3Bucket:         *s3Bucket,
			S3Prefix:         *s3Prefix,
			S3AccessKey:      *s3AccessKey,
			S3SecretKey:      *s3SecretKey,
			S3UseSSL:         *s3UseSSL,
			S3ForcePathStyle: *s3PathStyle,
			S3AutoCreate:     *s3AutoCreate,
			DeleteLocalAfter: *s3DeleteLocal,
		})
		if err != nil {
			log.Fatalf("init recording storage (%s): %v", *storageBackend, err)
		}
		defer storageMgr.Close()

		seededUsers, err := dbStore.EnsureDefaultUsers(*adminPass, *viewerPass)
		if err != nil {
			log.Fatalf("init default users: %v", err)
		}
		if seededUsers {
			log.Printf("[AUTH] initialized default accounts: admin / %s (role=admin), viewer / %s (role=viewer) — please change default passwords!",
				*adminPass, *viewerPass)
		}

		if len(rawRulesBytes) > 0 {
			if _, err := dbStore.EnsureInitialPolicy(rawRulesBytes); err != nil {
				log.Printf("[POLICY WARN] init policy version failed: %v", err)
			}
		}

		enrollTok, err := dbStore.GetOrCreateEnrollToken(*enrollTokenFlag)
		if err != nil {
			log.Fatalf("init enroll token: %v", err)
		}
		log.Printf("[CLUSTER] agent enrollment token ready (%s...)", enrollTok[:min(18, len(enrollTok))])

		if *seedDemo {
			if seeded, err := dbStore.SeedDemoData(outDir); err != nil {
				log.Printf("[DEMO WARN] seed demo data failed: %v", err)
			} else if seeded {
				log.Printf("[DEMO] seeded 3 multi-host demo agents, playable recordings, and audit events into %s", outDir)
			}
		}

		if added, updated, err := dbStore.SyncRecordingsFromDisk(outDir); err != nil {
			log.Printf("[SYNC WARN] scan %s failed: %v", outDir, err)
		} else if added > 0 || updated > 0 {
			log.Printf("[SYNC] indexed local recordings from %s (added=%d updated=%d)", outDir, added, updated)
		}

		jwtSecret = strings.TrimSpace(*jwtSecretFlag)
		if jwtSecret == "" {
			jwtSecret, err = dbStore.GetOrCreateJWTSecret()
			if err != nil {
				log.Fatalf("init jwt secret: %v", err)
			}
		}
	}

	// ==================== 模式 A：中心管理后台模式 (-mode=server / -web-only，无需 root) ====================
	if mode == "server" {
		addr := *webAddr
		if addr == "" {
			addr = ":8080"
		}
		webSrv := web.NewServer(web.ServerOptions{
			Store:          dbStore,
			StorageMgr:     storageMgr,
			RulesPath:      *rulesPath,
			RecordsDir:     outDir,
			JWTSecret:      jwtSecret,
			MetricsToken:   *metricsTokenFlag,
			SSHGatewayAddr: *sshGatewayAddr,
			GuacdAddr:      *guacdAddr,
			WebFS:          embeddedWebFS,
			WebDistDir: *webDistDir,
			StatusFunc: func() web.EngineStatus {
				curCfg, _ := rules.LoadConfig(*rulesPath)
				recOn := true
				scope := "login_or_tty"
				lMode := "auto"
				if curCfg != nil {
					recOn = rules.BoolOrDefault(curCfg.Recording.Enabled, true)
					scope = rules.LSMScopeString(rules.ParseLSMScope(curCfg.LSM.Scope))
					lMode = rules.ParseLSMMode(curCfg.LSM.Mode)
				}
				return web.EngineStatus{
					AgentAttached:   false,
					WebOnly:         true,
					LSMMode:         lMode,
					LSMScope:        scope,
					RecordingOn:     recOn,
					KernelLSMActive: kernelLSMList,
					Hostname:        dbStore.Hostname(),
					StartedAt:       startedAt,
				}
			},
		})

		httpSrv := &http.Server{
			Addr:              addr,
			Handler:           webSrv.Engine(),
			ReadHeaderTimeout: 10 * time.Second,
		}
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
		go func() {
			<-sigCh
			log.Println("shutting down central audit server...")
			webSrv.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = httpSrv.Shutdown(ctx)
		}()

		log.Printf("OpAudit Central Server running (addr=%s, db=%s, rules=%s, records=%s)",
			addr, *dbPath, *rulesPath, outDir)
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("web server error: %v", err)
		}
		return
	}

	// ==================== 模式 B/C：跨平台 HostSensor 守护 (all-in-one 或 agent) ====================
	if mode == "agent" && strings.TrimSpace(*serverURL) == "" {
		log.Fatalf("-server-url is required when running in -mode=agent")
	}

	idleTimeout, err := time.ParseDuration(cfg.Recording.IdleTimeout)
	if err != nil || idleTimeout <= 0 {
		idleTimeout = 10 * time.Minute
	}
	flushInterval, err := time.ParseDuration(cfg.Recording.FlushInterval)
	if err != nil || flushInterval <= 0 {
		flushInterval = 30 * time.Second
	}

	recEnabled := rules.BoolOrDefault(cfg.Recording.Enabled, true)
	injectBanner := rules.BoolOrDefault(cfg.Alerting.InjectTTYBanner, true)
	logNonTTY := rules.BoolOrDefault(cfg.Alerting.LogNonTTYBlocks, true)

	resolvedPTYSock := strings.TrimSpace(*ptySocketPath)
	if resolvedPTYSock == "" && runtime.GOOS != "linux" {
		resolvedPTYSock = filepath.Join(*spoolDir, "pty.sock")
	}

	hostSensor := newPlatformSensor(sensor.Options{
		LSMMode:       strings.TrimSpace(*lsmModeFlag),
		BSDAuditPipe:  *bsdAuditPipe,
		BSDEnableSnp:  *bsdEnableSnp,
		BSDEnableKill: *bsdEnableKill,
		PTYSocketPath: resolvedPTYSock,
	})

	ctx, cancel := context.WithCancel(context.Background())

	var mgr *SessionManager
	applyNewConfig := func(newCfg *rules.RuleConfig) error {
		if err := hostSensor.SyncRules(newCfg); err != nil {
			return err
		}
		if mgr != nil {
			mgr.UpdateConfig(
				rules.BoolOrDefault(newCfg.Recording.Enabled, true),
				rules.BoolOrDefault(newCfg.Alerting.InjectTTYBanner, true),
				rules.BoolOrDefault(newCfg.Alerting.LogNonTTYBlocks, true),
			)
		}
		return nil
	}

	var remoteClient *agentclient.Client
	if mode == "agent" {
		remoteClient, err = agentclient.New(agentclient.Options{
			ServerURL:        *serverURL,
			EnrollToken:      *enrollTokenFlag,
			AgentID:          *agentIDFlag,
			GroupName:        *groupName,
			SpoolDir:         *spoolDir,
			RulesCachePath:   filepath.Join(*spoolDir, "rules_synced.yaml"),
			KeepLocalRecords: *keepLocalRecords,
			TLSSkipVerify:    *tlsSkipVerify,
			CACertPath:       *caCertPath,
			HeartbeatSec:     *heartbeatSec,
			StatusProvider: func() agentclient.RuntimeSnapshot {
				st := hostSensor.Status()
				active := 0
				if mgr != nil {
					active = mgr.ActiveCount()
				}
				return agentclient.RuntimeSnapshot{
					LSMMode:          st.LSMMode,
					LSMExecActive:    st.LSMExecActive,
					LSMVFSActive:     st.LSMVFSActive,
					LSMScope:         st.LSMScope,
					AttachedHooks:    st.AttachedHooks,
					RecordingEnabled: st.RecordingEnabled,
					ActiveSessions:   active,
				}
			},
			OnApplyRules: applyNewConfig,
		})
		if err != nil {
			log.Fatalf("init agent client: %v", err)
		}
	}

	mgr = NewSessionManager(outDir, idleTimeout, recEnabled, injectBanner, logNonTTY, dbStore, remoteClient)
	go mgr.StartReaper(ctx, flushInterval)

	if err := hostSensor.Start(ctx, cfg, mgr.HandleSensorEvent); err != nil {
		log.Fatalf("start host sensor (%s): %v", runtime.GOOS, err)
	}
	defer hostSensor.Close()

	if remoteClient != nil {
		remoteClient.Start()
	}

	// all-in-one 模式：将本机也登记到主机资产表并定期刷心跳，同时支持远端 Agent 接入
	if mode == "all-in-one" && dbStore != nil {
		st := hostSensor.Status()
		_, _, _ = dbStore.RegisterOrUpdateAgent(store.AgentRegisterInput{
			AgentID:          "local",
			Hostname:         dbStore.Hostname(),
			IP:               "127.0.0.1",
			GroupName:        *groupName,
			OSInfo:           runtime.GOOS,
			KernelVersion:    detectLocalKernelRelease(),
			Arch:             runtime.GOARCH,
			AgentVersion:     agentclient.AgentVersion,
			LSMMode:          st.LSMMode,
			LSMExecActive:    st.LSMExecActive,
			LSMVFSActive:     st.LSMVFSActive,
			LSMScope:         st.LSMScope,
			AttachedHooks:    strings.Join(st.AttachedHooks, ","),
			RecordingEnabled: st.RecordingEnabled,
			RulesVersion:     dbStore.LatestPolicyVersionNumber(),
		})
		go func() {
			t := time.NewTicker(20 * time.Second)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					cur := hostSensor.Status()
					_ = dbStore.RecordAgentHeartbeat("local", store.AgentHeartbeatInput{
						LSMExecActive:    cur.LSMExecActive,
						LSMVFSActive:     cur.LSMVFSActive,
						LSMScope:         cur.LSMScope,
						AttachedHooks:    strings.Join(cur.AttachedHooks, ","),
						RecordingEnabled: cur.RecordingEnabled,
						RulesVersion:     dbStore.LatestPolicyVersionNumber(),
						ActiveSessions:   mgr.ActiveCount(),
					})
				}
			}
		}()
	}

	var httpSrv *http.Server
	var webSrv *web.Server
	if mode == "all-in-one" && strings.TrimSpace(*webAddr) != "" {
		webSrv = web.NewServer(web.ServerOptions{
			Store:          dbStore,
			StorageMgr:     storageMgr,
			RulesPath:      *rulesPath,
			RecordsDir:     outDir,
			JWTSecret:      jwtSecret,
			MetricsToken:   *metricsTokenFlag,
			SSHGatewayAddr: *sshGatewayAddr,
			GuacdAddr:      *guacdAddr,
			WebFS:          embeddedWebFS,
			WebDistDir:     *webDistDir,
			StatusFunc: func() web.EngineStatus {
				st := hostSensor.Status()
				secStr := st.KernelSecurity
				if secStr == "" {
					secStr = kernelLSMList
				}
				return web.EngineStatus{
					AgentAttached:   true,
					WebOnly:         false,
					LSMMode:         st.LSMMode,
					LSMExecActive:   st.LSMExecActive,
					LSMVFSActive:    st.LSMVFSActive,
					LSMScope:        st.LSMScope,
					AttachedHooks:   st.AttachedHooks,
					RecordingOn:     st.RecordingEnabled,
					KernelLSMActive: secStr,
					Hostname:        dbStore.Hostname(),
					StartedAt:       startedAt,
				}
			},
			ReloadFunc:   applyNewConfig,
			FlushSession: mgr.FlushSessionByKey,
		})
		mgr.storageMgr = storageMgr
		mgr.onAuditEvent = webSrv.NotifyAuditEvent
		httpSrv = &http.Server{
			Addr:              *webAddr,
			Handler:           webSrv.Engine(),
			ReadHeaderTimeout: 10 * time.Second,
		}
		go func() {
			log.Printf("[WEB] management console listening on %s", *webAddr)
			if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Printf("[WEB ERR] %v", err)
			}
		}()
	}

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	go func() {
		for sig := range sigCh {
			if sig == syscall.SIGHUP {
				log.Printf("received SIGHUP, reloading rules from %s...", *rulesPath)
				newCfg, err := rules.LoadConfig(*rulesPath)
				if err != nil {
					log.Printf("[RELOAD ERR] parse %s failed: %v", *rulesPath, err)
					continue
				}
				if err := applyNewConfig(newCfg); err != nil {
					log.Printf("[RELOAD ERR] sync rules to host sensor failed: %v", err)
					continue
				}
				log.Println("[RELOAD OK] host sensor cmd/vfs rules and alerting config updated atomically.")
				continue
			}
			log.Printf("received signal %v, shutting down...", sig)
			cancel()
			if webSrv != nil {
				webSrv.Close()
			}
			if httpSrv != nil {
				shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
				_ = httpSrv.Shutdown(shutCtx)
				shutCancel()
			}
			_ = hostSensor.Close()
			return
		}
	}()

	st := hostSensor.Status()
	log.Printf("TTY audit running (os=%s, backend=%s, mode=%s, rules=%s, out=%s, idle=%v, recording=%v, sensor_mode=%s, hooks=%s)",
		runtime.GOOS, st.Backend, mode, *rulesPath, outDir, idleTimeout, recEnabled, st.LSMMode, strings.Join(st.AttachedHooks, ","))

	<-ctx.Done()
	_ = hostSensor.Close()

	mgr.CloseAll()
	if remoteClient != nil {
		remoteClient.Close()
	}
	log.Println("all sessions archived cleanly.")
}

func detectLocalKernelRelease() string {
	var u unix.Utsname
	if err := unix.Uname(&u); err != nil {
		return ""
	}
	raw := u.Release[:]
	if idx := bytes.IndexByte(raw, 0); idx >= 0 {
		raw = raw[:idx]
	}
	return strings.TrimSpace(string(raw))
}
