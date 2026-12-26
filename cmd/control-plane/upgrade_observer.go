//go:build linux || darwin

package main

import (
	"errors"
	"net"
	"os"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

var errUpgradeObserverFD = errors.New("invalid upgrade observer descriptor")

// The supervisor must create a private socketpair and pass one endpoint.
// Check both addresses before FileConn changes the shared blocking mode.
// Consume the original descriptor even if validation fails.
func inheritedUpgradeObserver(f *os.File) (*net.UnixConn, error) {
	if f == nil {
		return nil, errUpgradeObserverFD
	}
	raw, err := f.SyscallConn()
	valid := false
	if err != nil || raw.Control(func(fd uintptr) {
		kind, err := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_TYPE)
		valid = err == nil && kind == unix.SOCK_STREAM && unnamedUpgradePair(fd)
	}) != nil || !valid {
		f.Close()
		return nil, errUpgradeObserverFD
	}
	conn, err := net.FileConn(f)
	closeErr := f.Close()
	stream, ok := conn.(*net.UnixConn)
	if err != nil || closeErr != nil || !ok {
		if conn != nil {
			conn.Close()
		}
		return nil, errUpgradeObserverFD
	}
	return stream, nil
}

func unnamedUpgradePair(fd uintptr) bool {
	if runtime.GOOS == "linux" {
		// Go represents an unnamed Linux socket and some abstract names
		// as "@". Only an unnamed address ends at the path offset.
		for _, call := range []uintptr{unix.SYS_GETSOCKNAME, unix.SYS_GETPEERNAME} {
			var addr unix.RawSockaddrUnix
			size := uint32(unsafe.Sizeof(addr))
			_, _, errno := syscall.Syscall(call, fd, uintptr(unsafe.Pointer(&addr)), uintptr(unsafe.Pointer(&size)))
			if errno != 0 || addr.Family != unix.AF_UNIX || size != uint32(unsafe.Offsetof(addr.Path)) {
				return false
			}
		}
		return true
	}
	local, err := unix.Getsockname(int(fd))
	l, ok := local.(*unix.SockaddrUnix)
	if err != nil || !ok || l.Name != "" {
		return false
	}
	peer, err := unix.Getpeername(int(fd))
	p, ok := peer.(*unix.SockaddrUnix)
	return err == nil && ok && p.Name == ""
}
