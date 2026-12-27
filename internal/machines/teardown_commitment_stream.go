//go:build unix

package machines

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"net"
	"time"
)

// Both endpoints must be provisioned independently on a private stream.
// The nonce binds one receipt to one delivery. It is not peer authentication.
// No statement, session or signature crosses this connection.
const (
	commitmentRequest = "shapebox/teardown-commitment/v1\x00"
	commitmentReceipt = "shapebox/teardown-commitment-received/v1\x00"
)

// Fixed fields followed by an EOF-delimited administrator ID.
func commitmentBody(nonce [32]byte, c teardownCommitment) []byte {
	b := append(nonce[:], c.Key[:]...)
	b = append(b, c.Digest...)
	return append(b, c.Actor...)
}

func sendTeardownCommitment(ctx context.Context, conn net.Conn, c teardownCommitment) (teardownCommitment, error) {
	var zero teardownCommitment
	if conn == nil || conn == (*net.UnixConn)(nil) {
		return zero, ErrConflict
	}
	defer conn.Close()
	if ctx == nil || !reviewIdentity.MatchString(c.Actor) || c.Key == [32]byte{} || !commandHash.MatchString(c.Digest) {
		return zero, ErrConflict
	}
	step, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	stream, stop, err := coldStreamDeadline(step, conn)
	if err != nil {
		return zero, ErrConflict
	}
	defer stop()
	var nonce [32]byte
	rand.Read(nonce[:])
	body := commitmentBody(nonce, c)
	request := append([]byte(commitmentRequest), body...)
	if !pairedCustodyLive(step) {
		return zero, ErrConflict
	}
	if n, err := stream.Write(request); err != nil || n != len(request) || stream.CloseWrite() != nil {
		return zero, ErrConflict
	}
	want := append([]byte(commitmentReceipt), body...)
	got, err := io.ReadAll(io.LimitReader(stream, int64(len(want)+1)))
	if err != nil || !bytes.Equal(got, want) || !pairedCustodyLive(step) {
		return zero, ErrConflict
	}
	return c, nil
}

// The recipient obtains actor and public key locally. Acknowledge only
// after the operator's retention callback succeeds, never on a partial read.
func receiveTeardownCommitment(ctx context.Context, conn net.Conn, actor string, key [32]byte, retain func(context.Context, teardownCommitment) error) error {
	if conn == nil || conn == (*net.UnixConn)(nil) {
		return ErrConflict
	}
	defer conn.Close()
	if ctx == nil || retain == nil || !reviewIdentity.MatchString(actor) || key == [32]byte{} {
		return ErrConflict
	}
	step, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	stream, stop, err := coldStreamDeadline(step, conn)
	if err != nil {
		return ErrConflict
	}
	defer stop()
	size := len(commitmentRequest) + 32 + 32 + 64 + len(actor)
	raw, err := io.ReadAll(io.LimitReader(stream, int64(size+1)))
	if err != nil || len(raw) != size || !bytes.HasPrefix(raw, []byte(commitmentRequest)) {
		return ErrConflict
	}
	body := raw[len(commitmentRequest):]
	c := teardownCommitment{Actor: actor, Key: key, Digest: string(body[64:128])}
	if [32]byte(body) == [32]byte{} || [32]byte(body[32:]) != key || string(body[128:]) != actor || !commandHash.MatchString(c.Digest) || !pairedCustodyLive(step) {
		return ErrConflict
	}
	if retain(step, c) != nil || !pairedCustodyLive(step) {
		return ErrConflict
	}
	receipt := append([]byte(commitmentReceipt), body...)
	if n, err := stream.Write(receipt); err != nil || n != len(receipt) || !pairedCustodyLive(step) {
		return ErrConflict
	}
	return nil
}
