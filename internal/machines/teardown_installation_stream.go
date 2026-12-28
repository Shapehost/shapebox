//go:build unix

package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"net"
	"time"
)

// The caller provisions a connected private Unix stream for one challenge.
// No path, proposed head, approval or signing material travels in the request.
const coldReplyLimit = 1024

type coldStreamReply struct {
	Successor teardownAssignmentAnchor
	Signature []byte
}

func coldStreamDeadline(ctx context.Context, conn net.Conn) (*net.UnixConn, func() bool, error) {
	stream, ok := conn.(*net.UnixConn)
	if !ok || stream == nil || stream.LocalAddr() == nil || stream.LocalAddr().Network() != "unix" || !pairedCustodyLive(ctx) {
		return nil, nil, ErrConflict
	}
	deadline, _ := ctx.Deadline()
	if stream.SetDeadline(deadline) != nil {
		return nil, nil, ErrConflict
	}
	return stream, context.AfterFunc(ctx, func() { stream.Close() }), nil
}

// serve owns conn even on refusal. Only a complete, nonzero nonce followed
// by EOF permits reading the retained record or invoking the signer.
func (s retainedColdSuccessor) serve(ctx context.Context, conn net.Conn) error {
	if conn == nil || conn == (*net.UnixConn)(nil) {
		return ErrConflict
	}
	defer conn.Close()
	if ctx == nil {
		return ErrConflict
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	stream, stop, err := coldStreamDeadline(ctx, conn)
	if err != nil {
		return ErrConflict
	}
	defer stop()
	request, err := io.ReadAll(io.LimitReader(stream, 33))
	if err != nil || len(request) != 32 || !pairedCustodyLive(ctx) {
		return ErrConflict
	}
	head, sig, err := s.reply(ctx, [32]byte(request))
	if err != nil {
		return ErrConflict
	}
	raw, err := json.Marshal(coldStreamReply{head, sig})
	if err != nil || len(raw) > coldReplyLimit || !pairedCustodyLive(ctx) {
		return ErrConflict
	}
	if n, err := stream.Write(raw); err != nil || n != len(raw) || !pairedCustodyLive(ctx) {
		return ErrConflict
	}
	return nil
}

// fetchColdSuccessor consumes conn and returns untrusted wire data. resolve
// verifies the signature against the fresh challenge and approved export.
func fetchColdSuccessor(ctx context.Context, conn net.Conn, nonce [32]byte) (teardownAssignmentAnchor, []byte, error) {
	var zero teardownAssignmentAnchor
	if conn == nil || conn == (*net.UnixConn)(nil) {
		return zero, nil, ErrConflict
	}
	defer conn.Close()
	if ctx == nil || nonce == [32]byte{} {
		return zero, nil, ErrConflict
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	stream, stop, err := coldStreamDeadline(ctx, conn)
	if err != nil {
		return zero, nil, ErrConflict
	}
	defer stop()
	if n, err := stream.Write(nonce[:]); err != nil || n != len(nonce) || stream.CloseWrite() != nil {
		return zero, nil, ErrConflict
	}
	raw, err := io.ReadAll(io.LimitReader(stream, coldReplyLimit+1))
	if err != nil || len(raw) > coldReplyLimit || !pairedCustodyLive(ctx) {
		return zero, nil, ErrConflict
	}
	var reply coldStreamReply
	if json.Unmarshal(raw, &reply) != nil || len(reply.Signature) != ed25519.SignatureSize ||
		!reply.Successor.WithinReviewLimit() || reply.Successor.Hash == [32]byte{} {
		return zero, nil, ErrConflict
	}
	canonical, err := json.Marshal(reply)
	if err != nil || !bytes.Equal(raw, canonical) || !pairedCustodyLive(ctx) {
		return zero, nil, ErrConflict
	}
	return reply.Successor, reply.Signature, nil
}
