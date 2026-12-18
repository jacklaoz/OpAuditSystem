//go:build !linux && !freebsd && !openbsd && !netbsd

package sensor

import (
	"errors"
	"net"
	"os"

	"golang.org/x/sys/unix"
)

func openPTY() (*os.File, *os.File, string, error) {
	return nil, nil, "", errors.New("pty allocation not implemented on this OS")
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
