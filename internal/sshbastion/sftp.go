package sshbastion

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"path"
	"sort"
	"strings"
	"time"

	"op-audit/internal/store"

	"github.com/pkg/sftp"
)

var (
	ErrSFTPForbidden         = errors.New("无权操作该 SSH 会话的 SFTP 文件")
	ErrCriticalPathProtected = errors.New("安全策略禁止通过 SFTP 删除或移动系统核心路径")
)

type SFTPFileEntry struct {
	Name    string    `json:"name"`
	Path    string    `json:"path"`
	Size    int64     `json:"size"`
	IsDir   bool      `json:"is_dir"`
	Mode    string    `json:"mode"`
	ModTime time.Time `json:"mod_time"`
}

var protectedSFTPExact = map[string]bool{
	"/":            true,
	"/etc":         true,
	"/data":        true,
	"/boot":        true,
	"/usr":         true,
	"/var":         true,
	"/bin":         true,
	"/sbin":        true,
	"/lib":         true,
	"/lib64":       true,
	"/root":        true,
	"/home":        true,
	"/etc/passwd":  true,
	"/etc/shadow":  true,
	"/etc/sudoers": true,
	"/etc/fstab":   true,
}

func isProtectedSFTPPath(raw string) bool {
	p := path.Clean(strings.TrimSpace(raw))
	if protectedSFTPExact[p] {
		return true
	}
	if strings.HasPrefix(p, "/dev/sd") || strings.HasPrefix(p, "/dev/vd") || strings.HasPrefix(p, "/dev/nvme") {
		return true
	}
	return false
}

func (m *Manager) getLiveSessionForSFTP(sessionUID string, webUserID uint, isAdmin bool) (*liveSession, *sftp.Client, error) {
	m.sessMu.RLock()
	ls, ok := m.sessions[sessionUID]
	m.sessMu.RUnlock()
	if !ok || ls == nil {
		return nil, nil, store.ErrNotFound
	}
	if !isAdmin && ls.webUserID != webUserID {
		return nil, nil, ErrSFTPForbidden
	}
	ls.sftpMu.Lock()
	defer ls.sftpMu.Unlock()
	if ls.sftpClient != nil {
		return ls, ls.sftpClient, nil
	}
	if ls.sshConn == nil {
		return nil, nil, errors.New("SSH 底层连接已关闭")
	}
	cli, err := sftp.NewClient(ls.sshConn)
	if err != nil {
		return nil, nil, fmt.Errorf("打开 SFTP 通道失败（请确认目标机 sshd 已启用 sftp subsystem）: %w", err)
	}
	ls.sftpClient = cli
	return ls, cli, nil
}

func (m *Manager) recordFileAudit(ls *liveSession, action, p, targetPath string, size int64, sha string, status, errMsg string) {
	now := time.Now()
	_ = m.store.CreateSSHFileLog(&store.SSHFileLog{
		SessionID:   ls.sessionID,
		SessionUID:  ls.sessionUID,
		AssetName:   ls.assetName,
		Host:        ls.host,
		RemoteUser:  ls.remoteUser,
		WebUsername: ls.webUsername,
		ClientIP:    ls.clientIP,
		Action:      action,
		Path:        p,
		TargetPath:  targetPath,
		FileSize:    size,
		SHA256:      sha,
		Status:      status,
		ErrorMsg:    errMsg,
		OccurredAt:  now,
	})

	if status == "blocked" {
		rnd, _ := store.RandomHex(5)
		ev := &store.AuditEvent{
			EventUID:   fmt.Sprintf("sftp-%d-%s", now.UnixNano(), rnd),
			AgentID:    "webssh-bastion",
			Hostname:   ls.assetName,
			HostIP:     ls.host,
			EventType:  "BLOCKED",
			Source:     "webssh:sftp(BLOCK)",
			RuleID:     "SFTP-PROTECT-001",
			Severity:   "CRITICAL",
			Action:     "KILL",
			Username:   fmt.Sprintf("%s->%s", ls.webUsername, ls.remoteUser),
			TTYName:    "sftp",
			Binary:     "sftp:" + strings.ToLower(action),
			Target:     p,
			SessionKey: ls.sessionUID,
			SessionUID: ls.sessionUID,
			Status:     store.EventStatusOpen,
			OccurredAt: now,
		}
		_ = m.store.CreateAuditEvent(ev)
		if m.notifier != nil {
			m.notifier.DispatchAuditEvent(ev)
		}
	}
}

func (m *Manager) SFTPList(sessionUID string, webUserID uint, isAdmin bool, dirPath string) (string, []SFTPFileEntry, error) {
	_, cli, err := m.getLiveSessionForSFTP(sessionUID, webUserID, isAdmin)
	if err != nil {
		return "", nil, err
	}
	target := strings.TrimSpace(dirPath)
	if target == "" {
		wd, wdErr := cli.Getwd()
		if wdErr == nil && wd != "" {
			target = wd
		} else {
			target = "/"
		}
	}
	target = path.Clean(target)
	infos, err := cli.ReadDir(target)
	if err != nil {
		return target, nil, err
	}
	entries := make([]SFTPFileEntry, 0, len(infos))
	for _, info := range infos {
		entries = append(entries, SFTPFileEntry{
			Name:    info.Name(),
			Path:    path.Join(target, info.Name()),
			Size:    info.Size(),
			IsDir:   info.IsDir(),
			Mode:    info.Mode().String(),
			ModTime: info.ModTime(),
		})
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].IsDir != entries[j].IsDir {
			return entries[i].IsDir
		}
		return strings.ToLower(entries[i].Name) < strings.ToLower(entries[j].Name)
	})
	return target, entries, nil
}

func (m *Manager) SFTPUpload(sessionUID string, webUserID uint, isAdmin bool, dirPath, fileName string, src io.Reader) (string, int64, string, error) {
	ls, cli, err := m.getLiveSessionForSFTP(sessionUID, webUserID, isAdmin)
	if err != nil {
		return "", 0, "", err
	}
	if !isAdmin && !ls.allowSFTPUpload {
		m.recordFileAudit(ls, "UPLOAD", path.Join(path.Clean(dirPath), path.Base(fileName)), "", 0, "", "blocked", "授权策略禁止当前用户 SFTP 上传")
		return "", 0, "", ErrSFTPForbidden
	}
	cleanName := path.Base(strings.ReplaceAll(strings.TrimSpace(fileName), "\\", "/"))
	if cleanName == "" || cleanName == "." || cleanName == ".." || cleanName == "/" {
		return "", 0, "", errors.New("非法文件名")
	}
	dir := strings.TrimSpace(dirPath)
	if dir == "" {
		if wd, wdErr := cli.Getwd(); wdErr == nil && wd != "" {
			dir = wd
		} else {
			dir = "/tmp"
		}
	}
	fullPath := path.Join(path.Clean(dir), cleanName)
	if isProtectedSFTPPath(fullPath) {
		m.recordFileAudit(ls, "UPLOAD", fullPath, "", 0, "", "blocked", ErrCriticalPathProtected.Error())
		return fullPath, 0, "", ErrCriticalPathProtected
	}

	dst, err := cli.Create(fullPath)
	if err != nil {
		m.recordFileAudit(ls, "UPLOAD", fullPath, "", 0, "", "failed", err.Error())
		return fullPath, 0, "", err
	}
	hasher := sha256.New()
	written, copyErr := io.Copy(dst, io.TeeReader(src, hasher))
	closeErr := dst.Close()
	if copyErr != nil {
		m.recordFileAudit(ls, "UPLOAD", fullPath, "", written, "", "failed", copyErr.Error())
		return fullPath, written, "", copyErr
	}
	if closeErr != nil {
		m.recordFileAudit(ls, "UPLOAD", fullPath, "", written, "", "failed", closeErr.Error())
		return fullPath, written, "", closeErr
	}
	sum := hex.EncodeToString(hasher.Sum(nil))
	m.recordFileAudit(ls, "UPLOAD", fullPath, "", written, sum, "success", "")
	return fullPath, written, sum, nil
}

func (m *Manager) SFTPDownload(sessionUID string, webUserID uint, isAdmin bool, filePath string) (rc io.ReadCloser, name string, size int64, finalize func(int64, error), err error) {
	ls, cli, err := m.getLiveSessionForSFTP(sessionUID, webUserID, isAdmin)
	if err != nil {
		return nil, "", 0, nil, err
	}
	cleanPath := path.Clean(strings.TrimSpace(filePath))
	if !isAdmin && !ls.allowSFTPDownload {
		m.recordFileAudit(ls, "DOWNLOAD", cleanPath, "", 0, "", "blocked", "授权策略禁止当前用户 SFTP 下载")
		return nil, "", 0, nil, ErrSFTPForbidden
	}
	st, err := cli.Stat(cleanPath)
	if err != nil {
		m.recordFileAudit(ls, "DOWNLOAD", cleanPath, "", 0, "", "failed", err.Error())
		return nil, "", 0, nil, err
	}
	if st.IsDir() {
		return nil, "", 0, nil, errors.New("不支持直接下载目录，请选择具体文件")
	}
	f, err := cli.Open(cleanPath)
	if err != nil {
		m.recordFileAudit(ls, "DOWNLOAD", cleanPath, "", 0, "", "failed", err.Error())
		return nil, "", 0, nil, err
	}
	doneFn := func(n int64, copyErr error) {
		if copyErr != nil {
			m.recordFileAudit(ls, "DOWNLOAD", cleanPath, "", n, "", "failed", copyErr.Error())
		} else {
			m.recordFileAudit(ls, "DOWNLOAD", cleanPath, "", n, "", "success", "")
		}
	}
	return f, path.Base(cleanPath), st.Size(), doneFn, nil
}

func (m *Manager) SFTPMkdir(sessionUID string, webUserID uint, isAdmin bool, dirPath string) error {
	ls, cli, err := m.getLiveSessionForSFTP(sessionUID, webUserID, isAdmin)
	if err != nil {
		return err
	}
	cleanPath := path.Clean(strings.TrimSpace(dirPath))
	if !isAdmin && !ls.allowSFTPUpload {
		m.recordFileAudit(ls, "MKDIR", cleanPath, "", 0, "", "blocked", "授权策略禁止当前用户 SFTP 新建目录")
		return ErrSFTPForbidden
	}
	if err := cli.MkdirAll(cleanPath); err != nil {
		m.recordFileAudit(ls, "MKDIR", cleanPath, "", 0, "", "failed", err.Error())
		return err
	}
	m.recordFileAudit(ls, "MKDIR", cleanPath, "", 0, "", "success", "")
	return nil
}

func (m *Manager) SFTPRemove(sessionUID string, webUserID uint, isAdmin bool, targetPath string) error {
	ls, cli, err := m.getLiveSessionForSFTP(sessionUID, webUserID, isAdmin)
	if err != nil {
		return err
	}
	cleanPath := path.Clean(strings.TrimSpace(targetPath))
	if !isAdmin && !ls.allowSFTPDelete {
		m.recordFileAudit(ls, "DELETE", cleanPath, "", 0, "", "blocked", "授权策略禁止当前用户 SFTP 删除文件")
		return ErrSFTPForbidden
	}
	if isProtectedSFTPPath(cleanPath) {
		m.recordFileAudit(ls, "DELETE", cleanPath, "", 0, "", "blocked", ErrCriticalPathProtected.Error())
		return ErrCriticalPathProtected
	}
	st, statErr := cli.Stat(cleanPath)
	if statErr != nil {
		m.recordFileAudit(ls, "DELETE", cleanPath, "", 0, "", "failed", statErr.Error())
		return statErr
	}
	var rmErr error
	if st.IsDir() {
		rmErr = cli.RemoveDirectory(cleanPath)
	} else {
		rmErr = cli.Remove(cleanPath)
	}
	if rmErr != nil {
		m.recordFileAudit(ls, "DELETE", cleanPath, "", st.Size(), "", "failed", rmErr.Error())
		return rmErr
	}
	m.recordFileAudit(ls, "DELETE", cleanPath, "", st.Size(), "", "success", "")
	return nil
}

func (m *Manager) SFTPRename(sessionUID string, webUserID uint, isAdmin bool, oldPath, newPath string) error {
	ls, cli, err := m.getLiveSessionForSFTP(sessionUID, webUserID, isAdmin)
	if err != nil {
		return err
	}
	oldClean := path.Clean(strings.TrimSpace(oldPath))
	newClean := path.Clean(strings.TrimSpace(newPath))
	if !isAdmin && !ls.allowSFTPDelete {
		m.recordFileAudit(ls, "RENAME", oldClean, newClean, 0, "", "blocked", "授权策略禁止当前用户 SFTP 重命名/移动文件")
		return ErrSFTPForbidden
	}
	if isProtectedSFTPPath(oldClean) || isProtectedSFTPPath(newClean) {
		m.recordFileAudit(ls, "RENAME", oldClean, newClean, 0, "", "blocked", ErrCriticalPathProtected.Error())
		return ErrCriticalPathProtected
	}
	if err := cli.Rename(oldClean, newClean); err != nil {
		m.recordFileAudit(ls, "RENAME", oldClean, newClean, 0, "", "failed", err.Error())
		return err
	}
	m.recordFileAudit(ls, "RENAME", oldClean, newClean, 0, "", "success", "")
	return nil
}
