//go:build netbsd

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

// NetBSD struct ptmget (<sys/tty.h>)
type netbsdPTMGet struct {
	Cfd int32
	Sfd int32
	Cn  [16]byte
	Sn  [16]byte
}

func openPTY() (*os.File, *os.File, string, error) {
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR, 0)
	if err != nil {
		return nil, nil, "", err
	}
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, master.Fd(), uintptr(unix.TIOCGRANTPT), 0); errno != 0 {
		_ = master.Close()
		return nil, nil, "", fmt.Errorf("TIOCGRANTPT: %w", errno)
	}
	var pg netbsdPTMGet
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, master.Fd(), uintptr(unix.TIOCPTSNAME), uintptr(unsafe.Pointer(&pg))); errno != 0 {
		_ = master.Close()
		return nil, nil, "", fmt.Errorf("TIOCPTSNAME: %w", errno)
	}
	sn := pg.Sn[:]
	if idx := bytes.IndexByte(sn, 0); idx >= 0 {
		sn = sn[:idx]
	}
	slavePath := strings.TrimSpace(string(sn))
	if !strings.HasPrefix(slavePath, "/dev/") {
		slavePath = "/dev/" + slavePath
	}
	slave, err := os.OpenFile(slavePath, os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		_ = master.Close()
		return nil, nil, "", err
	}
	return master, slave, strings.TrimPrefix(slavePath, "/dev/"), nil
}

func getTermios(fd int) (*unix.Termios, error) {
	return unix.IoctlGetTermios(fd, unix.TIOCGETA)
}

func setTermios(fd int, t *unix.Termios) error {
	return unix.IoctlSetTermios(fd, unix.TIOCSETA, t)
}

func peerCredFromConn(_ net.Conn) (uid uint32, pid uint32, ok bool) {
	return 0, 0, false
}
