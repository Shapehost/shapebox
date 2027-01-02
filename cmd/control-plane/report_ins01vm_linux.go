//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01fleet && ins01report && !ins01rollback && !ins01interrupt

package main

import (
	"context"
	"net"
	"net/http"
	"os"

	"github.com/shapehost/shapebox/internal/httpapi"
	"golang.org/x/sys/unix"
)

// The private launcher supplies a second unnamed socketpair reserved for
// first settlement. The startup observer and node transports stay separate.
func startInstalledReportInspection(ctx context.Context, handler http.Handler, observer *net.UnixConn) (func(), error) {
	conn, err := ins01ReportConn(4, observer)
	if err != nil {
		return nil, err
	}
	deliver, closeRetry, err := ins01SettlementChannel(observer, conn)
	if err != nil {
		conn.Close()
		return nil, err
	}
	stop, err := httpapi.StartINS01ReportInspection(ctx, handler, conn, deliver)
	if err != nil {
		conn.Close()
		closeRetry()
		return nil, err
	}
	return func() {
		stop()
		closeRetry()
	}, nil
}

func ins01ReportConn(fd int, others ...*net.UnixConn) (*net.UnixConn, error) {
	var report unix.Stat_t
	if (fd != 4 && fd != 5) || len(others) != fd-3 || unix.Fstat(fd, &report) != nil {
		return nil, errUpgradeObserverFD
	}
	for _, other := range others {
		if other == nil {
			return nil, errUpgradeObserverFD
		}
		var existing unix.Stat_t
		var checked bool
		raw, err := other.SyscallConn()
		if err != nil || raw.Control(func(n uintptr) {
			checked = unix.Fstat(int(n), &existing) == nil
		}) != nil || !checked || existing.Dev == report.Dev && existing.Ino == report.Ino {
			return nil, errUpgradeObserverFD
		}
	}
	peer, err := unix.GetsockoptUcred(fd, unix.SOL_SOCKET, unix.SO_PEERCRED)
	if err != nil || peer.Uid != 0 || peer.Gid != 0 || peer.Pid <= 1 || int(peer.Pid) != os.Getppid() {
		return nil, errUpgradeObserverFD
	}
	return inheritedUpgradeObserver(os.NewFile(uintptr(fd), "installed report inspection"))
}
