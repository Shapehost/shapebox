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
	const fd = 4
	if observer == nil {
		return nil, errUpgradeObserverFD
	}
	var report, startup unix.Stat_t
	raw, err := observer.SyscallConn()
	var checked bool
	if err != nil || unix.Fstat(fd, &report) != nil || raw.Control(func(n uintptr) {
		checked = unix.Fstat(int(n), &startup) == nil
	}) != nil || !checked || startup.Dev == report.Dev && startup.Ino == report.Ino {
		return nil, errUpgradeObserverFD
	}
	peer, err := unix.GetsockoptUcred(fd, unix.SOL_SOCKET, unix.SO_PEERCRED)
	if err != nil || peer.Uid != 0 || peer.Gid != 0 || peer.Pid <= 1 || int(peer.Pid) != os.Getppid() {
		return nil, errUpgradeObserverFD
	}
	conn, err := inheritedUpgradeObserver(os.NewFile(fd, "installed report inspection"))
	if err != nil {
		return nil, err
	}
	stop, err := httpapi.StartINS01ReportInspection(ctx, handler, conn)
	if err != nil {
		conn.Close()
		return nil, err
	}
	return stop, nil
}
