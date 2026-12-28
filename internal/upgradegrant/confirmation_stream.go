package upgradegrant

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"time"
)

const ConfirmationALPN = "shapebox-upgrade-confirmation/1"

// ReadConfirmation owns one connection. The witness supplies only a digest
// of its reviewed registration and a fresh challenge. It must compare the
// returned invocation with the running service independently.
func ReadConfirmation(ctx context.Context, conn *tls.Conn, peer [32]byte, r RollbackHeartbeatRegistration) (RollbackHeartbeatConfirmation, error) {
	var zero RollbackHeartbeatConfirmation
	s, digest, err := observationSession(ctx, conn, peer, r, ConfirmationALPN)
	if err != nil {
		return zero, errOperatorStream
	}
	defer s.Close()
	var req [64]byte
	copy(req[:], digest[:])
	rand.Read(req[32:])
	if s.Write(ctx, req[:]) != nil {
		return zero, errOperatorStream
	}
	reply, err := s.Read(ctx)
	if err != nil || len(reply) != 108 || !bytes.Equal(reply[:64], req[:]) {
		return zero, errOperatorStream
	}
	// Reject out-of-range fields before time.Unix can normalize them.
	seconds := int64(binary.BigEndian.Uint64(reply[96:104]))
	nanos := int64(binary.BigEndian.Uint32(reply[104:]))
	if seconds < r.RollbackIntent.Unix() || seconds >= r.Expires.Unix() || nanos >= int64(time.Second) {
		return zero, errOperatorStream
	}
	r.Intent, r.RollbackIntent, r.Expires = r.Intent.UTC(), r.RollbackIntent.UTC(), r.Expires.UTC()
	c := RollbackHeartbeatConfirmation{
		Registration: r,
		Invocation:   string(reply[64:96]),
		AcceptedAt:   time.Unix(seconds, nanos).UTC(),
	}
	if !c.Matches(r, c.Invocation) || c.AcceptedAt.After(time.Now()) || s.window.Err() != nil {
		return zero, errOperatorStream
	}
	return c, nil
}

// ServeConfirmation reads the operator's independently retained confirmation
// only after checking the registration digest. The reply echoes the request
// followed by the invocation, Unix seconds and nanoseconds in network order.
func ServeConfirmation(ctx context.Context, conn *tls.Conn, peer [32]byte, r RollbackHeartbeatRegistration, load func(context.Context) (RollbackHeartbeatConfirmation, error)) error {
	s, digest, err := observationSession(ctx, conn, peer, r, ConfirmationALPN)
	if err != nil {
		return errOperatorStream
	}
	defer s.Close()
	if load == nil {
		return errOperatorStream
	}
	req, err := s.Read(ctx)
	if err != nil || len(req) != 64 || !bytes.Equal(req[:32], digest[:]) || s.window.Err() != nil {
		return errOperatorStream
	}
	c, err := load(s.window)
	if err != nil || !c.Matches(r, c.Invocation) || c.AcceptedAt.After(time.Now()) || s.window.Err() != nil {
		return errOperatorStream
	}
	var reply [108]byte
	copy(reply[:64], req)
	copy(reply[64:96], c.Invocation)
	binary.BigEndian.PutUint64(reply[96:104], uint64(c.AcceptedAt.Unix()))
	binary.BigEndian.PutUint32(reply[104:], uint32(c.AcceptedAt.Nanosecond()))
	return s.Write(ctx, reply[:])
}
