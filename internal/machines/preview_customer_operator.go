//go:build unix

package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"io"
	"net"
	"path/filepath"
	"strings"
	"time"

	"github.com/shapehost/shapebox/internal/previeworigin"
)

const customerQueryDomain = "shapebox/customer-preview-query/v1\x00"

// CustomerPreviewOperator is pinned outside the project database. Each
// socket serves a single assignment and accepts only fresh challenges.
type CustomerPreviewOperator struct {
	Socket                string
	Key                   [32]byte
	MinimumInvalidThrough int64
}

// LoadCustomerPreviewFile obtains a fresh approval before returning a
// binding. The scope, policy, operator and digest come from the installer.
func (s *Store) LoadCustomerPreviewFile(ctx context.Context, scope previeworigin.CustomerScope, dashboard, shared string, op CustomerPreviewOperator, path string, pin [32]byte) (*CustomerPreview, error) {
	authority := customerAuthority{Key: op.Key, MinimumInvalidThrough: op.MinimumInvalidThrough, Fetch: op.fetch}
	return s.loadCustomerPreviewFile(ctx, scope, dashboard, shared, authority, path, pin)
}

func (op CustomerPreviewOperator) fetch(ctx context.Context, nonce [32]byte) (customerApproval, []byte, error) {
	var zero customerApproval
	if ctx == nil || ctx.Err() != nil || nonce == [32]byte{} || op.Key == [32]byte{} || op.MinimumInvalidThrough < 0 ||
		!filepath.IsAbs(op.Socket) || filepath.Clean(op.Socket) != op.Socket || strings.IndexByte(op.Socket, 0) >= 0 {
		return zero, nil, ErrConflict
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", op.Socket)
	if err != nil {
		return zero, nil, ErrConflict
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	stream, ok := conn.(*net.UnixConn)
	if !ok || conn.SetDeadline(deadline) != nil {
		return zero, nil, ErrConflict
	}
	query := append([]byte(customerQueryDomain), nonce[:]...)
	if n, err := conn.Write(query); err != nil || n != len(query) || stream.CloseWrite() != nil {
		return zero, nil, ErrConflict
	}

	// One fixed-size signed response followed by EOF. The operator cannot
	// substitute a second frame or keep the caller waiting indefinitely.
	const size = customerApprovalSize + ed25519.SignatureSize
	raw, err := io.ReadAll(io.LimitReader(conn, int64(size)+1))
	if err != nil || len(raw) != size || ctx.Err() != nil {
		return zero, nil, ErrConflict
	}
	msg, sig := raw[:customerApprovalSize], raw[customerApprovalSize:]
	if !ed25519.Verify(op.Key[:], msg, sig) {
		return zero, nil, ErrConflict
	}
	fields := msg[len(customerApprovalDomain)+32:]
	p := customerApproval{
		Installation: [32]byte(fields[:32]), Assignment: [32]byte(fields[32:64]), Receipt: [32]byte(fields[64:96]),
		Project: string(fields[96:128]), BindingID: string(fields[128:160]),
		Generation: int64(binary.BigEndian.Uint64(fields[160:168])), InvalidThrough: int64(binary.BigEndian.Uint64(fields[168:])),
	}
	expected, err := p.message(nonce)
	if err != nil || !bytes.Equal(msg, expected) || p.InvalidThrough < op.MinimumInvalidThrough || ctx.Err() != nil {
		return zero, nil, ErrConflict
	}
	return p, sig, nil
}
