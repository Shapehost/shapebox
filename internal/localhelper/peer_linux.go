//go:build linux

package localhelper

import (
	"golang.org/x/sys/unix"
	"net"
	"os"
	"syscall"
)

func ownedByRoot(st os.FileInfo) bool { s, ok := st.Sys().(*syscall.Stat_t); return ok && s.Uid == 0 }
func peerUID(c *net.UnixConn) (uint32, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return 0, err
	}
	var uid uint32
	var inner error
	err = raw.Control(func(fd uintptr) {
		cred, e := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
		inner = e
		if e == nil {
			uid = cred.Uid
		}
	})
	if err != nil {
		return 0, err
	}
	return uid, inner
}
