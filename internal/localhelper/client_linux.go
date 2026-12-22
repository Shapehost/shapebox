//go:build linux

package localhelper

import (
	"context"
	"errors"
	"golang.org/x/sys/unix"
	"net"
)

// ProbeProcess checks the root UID and the independently observed listener
// PID on the connection used for Probe. Callers must still establish process
// start time and executable continuity, and use an allowed client UID.
func ProbeProcess(ctx context.Context, socketPath string, expectedPID int) (ProbeResponse, error) {
	if expectedPID <= 1 || expectedPID > 1<<31-1 {
		return ProbeResponse{}, errors.New("invalid helper process ID")
	}
	return probeForPeer(ctx, socketPath, clientPeer{uid: 0, pid: expectedPID})
}

func clientIdentity(conn net.Conn) (clientPeer, error) {
	socket, ok := conn.(*net.UnixConn)
	if !ok {
		return clientPeer{}, errors.New("Unix connection required")
	}
	raw, err := socket.SyscallConn()
	if err != nil {
		return clientPeer{}, err
	}
	var cred *unix.Ucred
	var peerErr error
	if err = raw.Control(func(fd uintptr) { cred, peerErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) }); err != nil {
		return clientPeer{}, err
	}
	if peerErr != nil || cred == nil {
		return clientPeer{}, errors.New("peer credentials unavailable")
	}
	return clientPeer{uid: cred.Uid, pid: int(cred.Pid)}, nil
}
