//go:build linux

package hostruntime

import (
	"os"
	"runtime"

	"golang.org/x/sys/unix"
)

// LNX-22: the nsfs inode number of a network namespace is returned to the
// kernel's pool when the namespace is freed, so a namespace created later can
// carry the (dev, inode) a prepared record pinned. The network namespace
// cookie cannot: setup_net (net/core/net_namespace.c) takes it from a global
// 64-bit counter at creation, and it is never handed out again during the
// boot (the prepared record is bound to its boot). Kernel 5.14 and later
// assign it at creation and report it through SO_NETNS_COOKIE; the nsfs
// namespace-ID ioctl (NS_GET_ID) is not in 6.8, the supported host kernel.

// netnsCookieFD returns the cookie of the network namespace nsfs descriptor
// fd refers to. It enters that namespace on a dedicated, locked OS thread,
// makes a socket there, reads the socket's SO_NETNS_COOKIE and enters the
// thread's original namespace again. Only then is the thread unlocked; if
// it cannot return, it stays locked and is retired with its goroutine (the
// runtime ends it, or parks it for good if it is the main thread), so no
// other goroutine ever runs in the switched namespace. It needs CAP_SYS_ADMIN
// (setns). Tests replace it.
var netnsCookieFD = func(fd int) (uint64, error) {
	type result struct {
		cookie uint64
		err    error
	}
	done := make(chan result, 1)
	go func() {
		runtime.LockOSThread()
		own, e := unix.Open("/proc/thread-self/ns/net", unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if e != nil {
			runtime.UnlockOSThread()
			done <- result{err: e}
			return
		}
		defer unix.Close(own)
		if e = unix.Setns(fd, unix.CLONE_NEWNET); e != nil {
			runtime.UnlockOSThread()
			done <- result{err: e}
			return
		}
		var cookie uint64
		s, e := unix.Socket(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
		if e == nil {
			cookie, e = unix.GetsockoptUint64(s, unix.SOL_SOCKET, unix.SO_NETNS_COOKIE)
			unix.Close(s)
		}
		if back := unix.Setns(own, unix.CLONE_NEWNET); back != nil {
			done <- result{err: back}
			return
		}
		runtime.UnlockOSThread()
		done <- result{cookie, e}
	}()
	r := <-done
	if r.err != nil {
		return 0, r.err
	}
	if r.cookie == 0 {
		return 0, ErrRecoveryRequired
	}
	return r.cookie, nil
}

// namespaceCookie reads the cookie of the namespace f holds open.
func namespaceCookie(f *os.File) (uint64, error) {
	cookie, e := netnsCookieFD(int(f.Fd()))
	runtime.KeepAlive(f)
	return cookie, e
}

// recoveryNamespaceCookie accepts the pinned namespace f (opened by its
// (dev, inode)) only if it is the namespace the prepared record names: a
// record that carries a cookie needs the same cookie. A record without one
// was written by a helper before LNX-22 and keeps the (dev, inode) check
// alone. Once f is held its inode number cannot be reused, so every later
// (dev, inode) comparison during this recovery (the unused scan, the alias
// scan, the drain's re-open) refers to the same namespace.
func recoveryNamespaceCookie(f *os.File, expected uint64) error {
	if expected == 0 {
		return nil
	}
	got, e := namespaceCookie(f)
	if e != nil {
		return e
	}
	if got != expected {
		return ErrRecoveryRequired
	}
	return nil
}
