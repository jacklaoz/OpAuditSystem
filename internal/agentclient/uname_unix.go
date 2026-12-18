package agentclient

import (
	"bytes"
	"os/exec"
	"strings"

	"golang.org/x/sys/unix"
)

// detectKernelRelease 跨平台获取内核版本（兼容 Linux / FreeBSD / OpenBSD / NetBSD / Darwin，零 CGO）
func detectKernelRelease() string {
	var u unix.Utsname
	if err := unix.Uname(&u); err == nil {
		raw := u.Release[:]
		if idx := bytes.IndexByte(raw, 0); idx >= 0 {
			raw = raw[:idx]
		}
		if s := strings.TrimSpace(string(raw)); s != "" {
			return s
		}
	}
	if out, err := exec.Command("uname", "-r").Output(); err == nil {
		return strings.TrimSpace(string(out))
	}
	return ""
}
