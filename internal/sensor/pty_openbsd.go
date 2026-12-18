//go:build openbsd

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

// OpenBSD struct ptmget (<sys/tty.h>)
type openbsdPTMGet struct {
	Cfd int32
	Sfd int32
	Cn  [16]byte
	Sn  [16]byte
}

// OpenBSD struct sockpeercred (<sys/socket.h>)
type openbsdPeerCred struct {
	UID uint32
	GID uint32
	PID int32
}

func openPTY() (*os.File, *os.File, string, error) {
	ptm, err := os.OpenFile("/dev/ptm", os.O_RDWR, 0)
	if err != nil {
		return nil, nil, "", err
	}
	defer ptm.Close()

	var pg openbsdPTMGet
	// OpenBSD PTMGET = _IOR('t', 1, struct ptmget)
	ptmgetIoctl := uintptr(0x40000000) | (unsafe.Sizeof(pg) << 16) | (uintptr('t') << 8) | 1
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, ptm.Fd(), ptmgetIoctl, uintptr(unsafe.Pointer(&pg))); errno != 0 {
		return nil, nil, "", fmt.Errorf("PTMGET: %w", errno)
	}
	sn := pg.Sn[:]
	if idx := bytes.IndexByte(sn, 0); idx >= 0 {
		sn = sn[:idx]
	}
	name := strings.TrimPrefix(strings.TrimSpace(string(sn)), "/dev/")
	master := os.NewFile(uintptr(pg.Cfd), "ptm-master")
	slave := os.NewFile(uintptr(pg.Sfd), "/dev/"+name)
	return master, slave, name, nil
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
	var cred openbsdPeerCred
	var sockErr error
	_ = raw.Control(func(fd uintptr) {
		n := uint32(unsafe.Sizeof(cred))
		_, _, errno := unix.Syscall6(
			unix.SYS_GETSOCKOPT,
			fd,
			uintptr(unix.SOL_SOCKET),
			uintptr(unix.SO_PEERCRED),
			uintptr(unsafe.Pointer(&cred)),
			uintptr(unsafe.Pointer(&n)),
			0,
		)
		if errno != 0 {
			sockErr = errno
		}
	})
	if sockErr != nil {
		return 0, 0, false
	}
	return cred.UID, uint32(cred.PID), true
}
