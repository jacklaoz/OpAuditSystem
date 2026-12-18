//go:build freebsd

package sensor

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

type fiodgnameArg struct {
	Len int32
	_   int32
	Buf *byte
}

func openPTY() (*os.File, *os.File, string, error) {
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR, 0)
	if err != nil {
		return nil, nil, "", err
	}
	// 确认并解锁 FreeBSD PTY master
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, master.Fd(), uintptr(unix.TIOCPTMASTER), 0); errno != 0 {
		_ = master.Close()
		return nil, nil, "", fmt.Errorf("TIOCPTMASTER: %w", errno)
	}
	var nameBuf [64]byte
	arg := fiodgnameArg{
		Len: int32(len(nameBuf)),
		Buf: &nameBuf[0],
	}
	// FreeBSD FIODGNAME = _IOW('f', 120, struct fiodgname_arg)
	fiodgname := uintptr(0x80000000) | (unsafe.Sizeof(arg) << 16) | (uintptr('f') << 8) | 120
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, master.Fd(), fiodgname, uintptr(unsafe.Pointer(&arg))); errno != 0 {
		_ = master.Close()
		return nil, nil, "", fmt.Errorf("FIODGNAME: %w", errno)
	}
	raw := nameBuf[:]
	if idx := bytes.IndexByte(raw, 0); idx >= 0 {
		raw = raw[:idx]
	}
	relName := strings.TrimPrefix(strings.TrimSpace(string(raw)), "/dev/")
	slavePath := "/dev/" + relName
	slave, err := os.OpenFile(slavePath, os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		_ = master.Close()
		return nil, nil, "", err
	}
	return master, slave, relName, nil
}

func getTermios(fd int) (*unix.Termios, error) {
	return unix.IoctlGetTermios(fd, unix.TIOCGETA)
}

func setTermios(fd int, t *unix.Termios) error {
	return unix.IoctlSetTermios(fd, unix.TIOCSETA, t)
}

func peerCredFromConn(conn net.Conn) (uid uint32, pid uint32, ok bool) {
	uc, isUnix := conn.(*net.UnixConn)
	if !isUnix {
		return 0, 0, false
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return 0, 0, false
	}
	var cred *unix.Xucred
	_ = raw.Control(func(fd uintptr) {
		cred, err = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	})
	if err != nil || cred == nil {
		return 0, 0, false
	}
	return cred.Uid, 0, true
}
