package upgradegrant

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"time"

	"golang.org/x/sys/unix"
)

// Publication identifies the acknowledgement after the agent completed
// both syncs. The installer must compare the original named file, the
// observed service process and the independently accepted heartbeat.
type Publication struct {
	Ack         HeartbeatAck `json:"ack"`
	Device      uint64       `json:"device"`
	Inode       uint64       `json:"inode"`
	ChangedSec  int64        `json:"changed_sec"`
	ChangedNsec int64        `json:"changed_nsec"`
	Size        int64        `json:"size"`
}

const publicationLimit = 2048

var errPublication = errors.New("upgrade publication not confirmed")

func (p Publication) Valid() bool {
	if !p.Ack.Valid() || p.Device == 0 || p.Inode == 0 || p.ChangedSec <= 0 || p.ChangedNsec < 0 || p.ChangedNsec >= 1e9 {
		return false
	}
	raw, err := json.Marshal(p.Ack)
	return err == nil && p.Size == int64(len(raw))
}

// PublicationReceiver checks the connected installer peer before the
// agent sends its heartbeat. It does not authorize service startup.
func PublicationReceiver(conn *net.UnixConn) bool {
	return publicationPeerPID(conn, 0, 0) > 1
}

func publicationPeerPID(conn *net.UnixConn, uid, gid uint32) int {
	if conn == nil {
		return 0
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0
	}
	pid := 0
	err = raw.Control(func(fd uintptr) {
		domain, err := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_DOMAIN)
		if err != nil || domain != unix.AF_UNIX {
			return
		}
		kind, err := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_TYPE)
		if err != nil || kind != unix.SOCK_SEQPACKET {
			return
		}
		peer, err := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
		if err == nil && peer.Pid > 1 && peer.Uid == uid && peer.Gid == gid {
			pid = int(peer.Pid)
		}
	})
	if err != nil {
		return 0
	}
	return pid
}

// The caller owns a dedicated connected socket and closes it on every
// outcome. SO_PEERCRED identifies the connection peer, not the current
// holder of a transferred descriptor. Neither end may delegate the socket.
func publicationPeer(ctx context.Context, conn *net.UnixConn, uid, gid uint32) (int, func() bool, error) {
	if ctx == nil || ctx.Err() != nil || conn == nil {
		return 0, nil, errPublication
	}
	deadline, ok := ctx.Deadline()
	if !ok {
		return 0, nil, errPublication
	}
	if limit := time.Now().Add(180 * time.Second); deadline.After(limit) {
		deadline = limit
	}
	pid := publicationPeerPID(conn, uid, gid)
	if pid == 0 || conn.SetDeadline(deadline) != nil || ctx.Err() != nil {
		return 0, nil, errPublication
	}
	stop := context.AfterFunc(ctx, func() { conn.SetDeadline(time.Now()) })
	return pid, stop, nil
}

// Send reports one completed publication to the root installer.
func (p Publication) Send(ctx context.Context, conn *net.UnixConn) error {
	return p.send(ctx, conn, 0, 0)
}

func (p Publication) send(ctx context.Context, conn *net.UnixConn, uid, gid uint32) error {
	if !p.Valid() {
		return errPublication
	}
	raw, err := json.Marshal(p)
	if err != nil || len(raw) > publicationLimit {
		return errPublication
	}
	_, stop, err := publicationPeer(ctx, conn, uid, gid)
	if err != nil {
		return err
	}
	defer stop()
	n, err := conn.Write(raw)
	if err != nil || n != len(raw) || ctx.Err() != nil {
		return errPublication
	}
	return nil
}

// ReceivePublication returns the service peer PID for comparison with
// both live node observations. Never retry a failed or uncertain read.
func ReceivePublication(ctx context.Context, conn *net.UnixConn) (Publication, int, error) {
	return receivePublication(ctx, conn, 61002, 61002)
}

func receivePublication(ctx context.Context, conn *net.UnixConn, uid, gid uint32) (Publication, int, error) {
	pid, stop, err := publicationPeer(ctx, conn, uid, gid)
	if err != nil {
		return Publication{}, 0, err
	}
	defer stop()
	// Read discards ancillary rights. One extra byte detects truncation of
	// an oversized packet even if the prefix would be valid on its own.
	var buf [publicationLimit + 1]byte
	n, err := conn.Read(buf[:])
	var p Publication
	if err != nil || n == 0 || n > publicationLimit || ctx.Err() != nil || json.Unmarshal(buf[:n], &p) != nil || !p.Valid() {
		return Publication{}, 0, errPublication
	}
	raw, err := json.Marshal(p)
	if err != nil || !bytes.Equal(raw, buf[:n]) || ctx.Err() != nil {
		return Publication{}, 0, errPublication
	}
	return p, pid, nil
}
