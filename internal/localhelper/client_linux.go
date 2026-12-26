//go:build linux

package localhelper

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"golang.org/x/sys/unix"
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

// GenerationProcess binds the generation GET to a root listener with the
// independently observed PID. The caller must also verify service ownership,
// process start time and executable continuity across the observation.
func GenerationProcess(ctx context.Context, socketPath string, expectedPID int) (hostruntime.GenerationObservation, error) {
	if expectedPID <= 1 || expectedPID > 1<<31-1 {
		return hostruntime.GenerationObservation{}, errors.New("invalid helper process ID")
	}
	return generationForPeer(ctx, socketPath, clientPeer{uid: 0, pid: expectedPID})
}

func generationForPeer(ctx context.Context, path string, peer clientPeer) (hostruntime.GenerationObservation, error) {
	g, err := requestGeneration(ctx, path, peer, generationTimeout)
	if err != nil {
		return hostruntime.GenerationObservation{}, err
	}
	if err := ctx.Err(); err != nil {
		return hostruntime.GenerationObservation{}, err
	}
	return g, nil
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

// StoppedStackProcess pins the root listener on the connection that reads
// the partial stack. The installer must independently bind its lifetime and
// executable across this read and verify the stopped node and resources.
func StoppedStackProcess(ctx context.Context, socketPath string, expectedPID int) (hostruntime.StoppedStackObservation, error) {
	if expectedPID <= 1 || expectedPID > 1<<31-1 {
		return hostruntime.StoppedStackObservation{}, errors.New("invalid helper process ID")
	}
	return stoppedStackForPeer(ctx, socketPath, clientPeer{uid: 0, pid: expectedPID})
}

func stoppedStackForPeer(ctx context.Context, path string, peer clientPeer) (hostruntime.StoppedStackObservation, error) {
	var raw json.RawMessage
	if err := helperRequestForPeer(ctx, path, peer, generationTimeout, http.MethodGet, stoppedStackPath, nil, &raw); err != nil {
		return hostruntime.StoppedStackObservation{}, err
	}
	var s hostruntime.StoppedStackObservation
	if decodeHelperResponse(raw, &s) != nil || !s.Valid() {
		return hostruntime.StoppedStackObservation{}, errors.New("invalid stopped stack observation")
	}
	// Reject duplicate fields and aliases before forwarding the digest.
	canonical, err := json.Marshal(s)
	if err != nil || !bytes.Equal(canonical, raw) {
		return hostruntime.StoppedStackObservation{}, errors.New("noncanonical stopped stack observation")
	}
	if err := ctx.Err(); err != nil {
		return hostruntime.StoppedStackObservation{}, err
	}
	return s, nil
}
