package upgradegrant

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"os"
)

// Both endpoints know the exact publication, so compare canonical bytes
// directly. Neither the start packet nor the publication can be a release.
type releasePacket struct {
	Version  int         `json:"version"`
	PID      int         `json:"pid"`
	Verified Publication `json:"verified"`
}

// SendRelease ends the installer's write direction after the durable
// node_verified record and final checks. Never retry an uncertain release.
func SendRelease(ctx context.Context, conn *net.UnixConn, pid int, p Publication) error {
	return serviceAccounts().sendRelease(ctx, conn, pid, p)
}

func (a startAccounts) sendRelease(ctx context.Context, conn *net.UnixConn, pid int, p Publication) error {
	if !p.Valid() || os.Geteuid() != int(a.installerUID) || os.Getegid() != int(a.installerGID) {
		return errStartChannel
	}
	peer, stop, err := publicationPeer(ctx, conn, a.nodeUID, a.nodeGID)
	if err != nil {
		return errStartChannel
	}
	defer stop()
	if peer != pid || conn.LocalAddr() == nil || conn.LocalAddr().String() != startAddress(p.Ack.Pending) {
		return errStartChannel
	}
	raw, err := json.Marshal(releasePacket{2, pid, p})
	if err != nil || len(raw) > publicationLimit || ctx.Err() != nil {
		return errStartChannel
	}
	n, err := conn.Write(raw)
	if err != nil || n != len(raw) || conn.CloseWrite() != nil || ctx.Err() != nil {
		return errStartChannel
	}
	return nil
}

// AwaitRelease keeps qualification and workers behind the installer check.
// Only the same connected installer may release the exact published file.
func AwaitRelease(ctx context.Context, conn *net.UnixConn, p Publication) error {
	return serviceAccounts().awaitRelease(ctx, conn, p)
}

func (a startAccounts) awaitRelease(ctx context.Context, conn *net.UnixConn, p Publication) error {
	if !p.Valid() || os.Geteuid() != int(a.nodeUID) || os.Getegid() != int(a.nodeGID) {
		return errStartChannel
	}
	_, stop, err := publicationPeer(ctx, conn, a.installerUID, a.installerGID)
	if err != nil {
		return errStartChannel
	}
	defer stop()
	if conn.RemoteAddr() == nil || conn.RemoteAddr().String() != startAddress(p.Ack.Pending) {
		return errStartChannel
	}
	want, err := json.Marshal(releasePacket{2, os.Getpid(), p})
	if err != nil || len(want) > publicationLimit {
		return errStartChannel
	}
	var raw [publicationLimit + 1]byte
	n, err := conn.Read(raw[:])
	if err != nil || !bytes.Equal(raw[:n], want) || ctx.Err() != nil {
		return errStartChannel
	}
	if n, err := conn.Read(raw[:]); n != 0 || err != io.EOF || ctx.Err() != nil {
		return errStartChannel
	}
	return nil
}
