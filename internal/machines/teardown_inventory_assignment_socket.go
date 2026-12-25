//go:build unix

package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"net"
	"path/filepath"
	"strings"
	"time"
)

type assignmentCustodySocket string

type assignmentCustodyReply struct {
	Proof     assignmentCustodyProof
	Signature []byte
}

// Each challenge has its own connection. EOF delimits both messages.
// The authority verifies the signature and independent pins in resolve.
func (s assignmentCustodySocket) fetch(ctx context.Context, nonce [32]byte) (assignmentCustodyProof, []byte, error) {
	var zero assignmentCustodyProof
	path := string(s)
	if ctx == nil || assignmentReviewExpired(ctx) || nonce == [32]byte{} ||
		!filepath.IsAbs(path) || filepath.Clean(path) != path || strings.IndexByte(path, 0) >= 0 {
		return zero, nil, ErrConflict
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", path)
	if err != nil {
		return zero, nil, ErrConflict
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	stream, ok := conn.(*net.UnixConn)
	if !ok || conn.SetDeadline(deadline) != nil || assignmentReviewExpired(ctx) {
		return zero, nil, ErrConflict
	}
	if n, err := conn.Write(nonce[:]); err != nil || n != len(nonce) || stream.CloseWrite() != nil {
		return zero, nil, ErrConflict
	}

	const limit = 8192
	raw, err := io.ReadAll(io.LimitReader(conn, limit+1))
	if err != nil || len(raw) > limit || assignmentReviewExpired(ctx) {
		return zero, nil, ErrConflict
	}
	var reply assignmentCustodyReply
	if json.Unmarshal(raw, &reply) != nil || len(reply.Signature) != ed25519.SignatureSize {
		return zero, nil, ErrConflict
	}
	canonical, err := json.Marshal(reply)
	if err != nil || !bytes.Equal(raw, canonical) || assignmentReviewExpired(ctx) {
		return zero, nil, ErrConflict
	}
	return reply.Proof, reply.Signature, nil
}
