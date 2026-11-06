//go:build linux && (amd64 || arm64)

package guestprotocol

import (
	"fmt"
	"net"
	"os"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

const afVSock = 40

// sockaddrVM matches Linux sockaddr_vm. Only the hypervisor CID (2) is accepted.
type sockaddrVM struct {
	Family   uint16
	Reserved uint16
	Port     uint32
	CID      uint32
	Flags    uint8
	Zero     [3]uint8
}
type vsockAddr struct{ cid, port uint32 }

func (a vsockAddr) Network() string { return "vsock" }
func (a vsockAddr) String() string  { return fmt.Sprintf("%d:%d", a.cid, a.port) }

type vsockConn struct {
	*os.File
	local, remote vsockAddr
}

func (c *vsockConn) LocalAddr() net.Addr  { return c.local }
func (c *vsockConn) RemoteAddr() net.Addr { return c.remote }

// os.File supplies Read/Write/Close and deadline methods with runtime netpoll.
type vsockListener struct {
	mu     sync.Mutex
	fd     int
	port   uint32
	closed bool
}

func ListenVSock(port uint32) (net.Listener, error) {
	if port == 0 || port == ^uint32(0) {
		return nil, fmt.Errorf("invalid vsock port")
	}
	fd, err := syscall.Socket(afVSock, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC|syscall.SOCK_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	addr := sockaddrVM{Family: afVSock, Port: port, CID: ^uint32(0)}
	_, _, errno := syscall.RawSyscall(syscall.SYS_BIND, uintptr(fd), uintptr(unsafe.Pointer(&addr)), unsafe.Sizeof(addr))
	if errno != 0 {
		syscall.Close(fd)
		return nil, errno
	}
	if err = syscall.Listen(fd, 16); err != nil {
		syscall.Close(fd)
		return nil, err
	}
	return &vsockListener{fd: fd, port: port}, nil
}
func (l *vsockListener) Addr() net.Addr { return vsockAddr{cid: ^uint32(0), port: l.port} }
func (l *vsockListener) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return net.ErrClosed
	}
	l.closed = true
	return syscall.Close(l.fd)
}
func (l *vsockListener) Accept() (net.Conn, error) {
	for {
		var addr sockaddrVM
		n := uint32(unsafe.Sizeof(addr))
		l.mu.Lock()
		if l.closed {
			l.mu.Unlock()
			return nil, net.ErrClosed
		}
		fd, _, errno := syscall.RawSyscall6(syscall.SYS_ACCEPT4, uintptr(l.fd), uintptr(unsafe.Pointer(&addr)), uintptr(unsafe.Pointer(&n)), syscall.SOCK_CLOEXEC|syscall.SOCK_NONBLOCK, 0, 0)
		l.mu.Unlock()
		if errno == syscall.EAGAIN || errno == syscall.EINTR {
			time.Sleep(10 * time.Millisecond)
			continue
		}
		if errno != 0 {
			return nil, errno
		}
		if n != uint32(unsafe.Sizeof(addr)) || addr.Family != afVSock || addr.CID != 2 {
			syscall.Close(int(fd))
			continue
		}
		f := os.NewFile(fd, "guest-vsock")
		if f == nil {
			syscall.Close(int(fd))
			return nil, fmt.Errorf("invalid accepted descriptor")
		}
		return &vsockConn{File: f, local: vsockAddr{cid: ^uint32(0), port: l.port}, remote: vsockAddr{cid: addr.CID, port: addr.Port}}, nil
	}
}
