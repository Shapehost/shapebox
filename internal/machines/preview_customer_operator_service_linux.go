package machines

import (
	"context"
	"crypto/ed25519"
	"net"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// AnswerCustomerPreviewOperator takes ownership of one connected Unix stream.
// The service manager supplies the review pin and minimum invalidated generation
// independently of the files and project database. Hold the shared review lock
// through the reply. A withdrawal must take the exclusive lock before replacing
// the review and advancing the independently stored floor.
func AnswerCustomerPreviewOperator(parent context.Context, conn *net.UnixConn, path string, pin [32]byte, minimumInvalidThrough int64) error {
	if conn == nil {
		return ErrConflict
	}
	defer conn.Close()
	if parent == nil || parent.Err() != nil || os.Geteuid() == 0 || os.Getuid() != os.Geteuid() {
		return ErrConflict
	}
	ctx, cancel := context.WithTimeout(parent, 2*time.Second)
	defer cancel()
	uid, ok := customerOperatorPeer(conn)
	if !ok {
		return ErrConflict
	}
	files, err := loadCustomerOperator(ctx, path, pin, minimumInvalidThrough)
	if err != nil {
		return ErrConflict
	}
	defer files.close()
	if uid != files.peerUID || !files.intact() {
		return ErrConflict
	}
	sign := func(step context.Context, msg []byte) ([]byte, error) {
		if step.Err() != nil || !files.intact() || time.Now().Unix() >= files.expires {
			return nil, ErrConflict
		}
		return ed25519.Sign(files.key, msg), nil
	}
	authority := customerAuthority{
		Key:                   [32]byte(files.key.Public().(ed25519.PublicKey)),
		MinimumInvalidThrough: files.floor,
		Fetch: func(step context.Context, nonce [32]byte) (customerApproval, []byte, error) {
			return files.review.answerCustomerApproval(step, files.receipt, files.floor, nonce, sign)
		},
	}
	return files.review.respondCustomerQuery(ctx, conn, authority, files.receipt, files.expires, files.intact)
}

func customerOperatorPeer(conn *net.UnixConn) (uint32, bool) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, false
	}
	var uid uint32
	err = raw.Control(func(fd uintptr) {
		kind, err := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_TYPE)
		if err != nil || kind != unix.SOCK_STREAM {
			return
		}
		peer, err := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
		if err == nil && peer.Pid > 0 && peer.Uid != ^uint32(0) {
			uid = peer.Uid
		}
	})
	return uid, err == nil && uid != 0
}
