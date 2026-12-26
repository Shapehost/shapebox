package upgradegrant

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"time"
)

const ObservationReadyALPN = "shapebox-upgrade-observation-ready/1"
const ObservationALPN = "shapebox-upgrade-observation/1"

// Both peers select the registration locally. Only its digest and a fresh
// challenge cross the wire in the request, never a proposed invocation.
func observationSession(ctx context.Context, conn *tls.Conn, peer [32]byte, r RollbackHeartbeatRegistration, protocol string) (*operatorSession, [32]byte, error) {
	var zero [32]byte
	if conn == nil {
		return nil, zero, errOperatorStream
	}
	if ctx == nil || !r.Valid() || time.Now().Before(r.RollbackIntent) || !time.Now().Before(r.Expires) {
		conn.NetConn().Close()
		return nil, zero, errOperatorStream
	}
	if _, ok := ctx.Deadline(); !ok {
		conn.NetConn().Close()
		return nil, zero, errOperatorStream
	}
	r.Intent, r.RollbackIntent, r.Expires = r.Intent.UTC(), r.RollbackIntent.UTC(), r.Expires.UTC()
	raw, err := json.Marshal(r)
	if err != nil {
		conn.NetConn().Close()
		return nil, zero, errOperatorStream
	}
	window, cancel := context.WithDeadline(ctx, r.Expires)
	s, err := openPinnedSession(window, conn, peer, protocol)
	if err != nil {
		cancel()
		return nil, zero, errOperatorStream
	}
	context.AfterFunc(s.window, cancel)
	if s.local == r.Certificate || s.peer == r.Certificate {
		s.Close()
		return nil, zero, errOperatorStream
	}
	return s, sha256.Sum256(raw), nil
}

// ReadObservation owns one connection and accepts only a response to this
// registration and challenge. A new measurement needs a new TLS session.
func ReadObservation(ctx context.Context, conn *tls.Conn, peer [32]byte, r RollbackHeartbeatRegistration) (string, error) {
	s, digest, err := observationSession(ctx, conn, peer, r, ObservationALPN)
	if err != nil {
		return "", errOperatorStream
	}
	defer s.Close()
	var req [64]byte
	copy(req[:], digest[:])
	rand.Read(req[32:])
	if s.Write(ctx, req[:]) != nil {
		return "", errOperatorStream
	}
	reply, err := s.Read(ctx)
	if err != nil || len(reply) != 96 || !bytes.Equal(reply[:64], req[:]) || !ValidServiceInvocation(string(reply[64:])) || s.window.Err() != nil {
		return "", errOperatorStream
	}
	return string(reply[64:]), nil
}

// ServeObservation owns the connection. The independently provisioned
// reader must verify the live restart and generation on every call.
func ServeObservation(ctx context.Context, conn *tls.Conn, peer [32]byte, r RollbackHeartbeatRegistration, observe func(context.Context) (string, error)) error {
	s, digest, err := observationSession(ctx, conn, peer, r, ObservationALPN)
	if err != nil {
		return errOperatorStream
	}
	defer s.Close()
	if observe == nil {
		return errOperatorStream
	}
	req, err := s.Read(ctx)
	if err != nil || len(req) != 64 || !bytes.Equal(req[:32], digest[:]) || s.window.Err() != nil {
		return errOperatorStream
	}
	id, err := observe(s.window)
	if err != nil || !ValidServiceInvocation(id) {
		return errOperatorStream
	}
	return s.Write(ctx, append(req, id...))
}

// CheckObservationReady requires a fresh acknowledgement from the
// independently pinned observer before connecting to the installer.
// It cannot produce a service invocation or confirm a heartbeat.
func CheckObservationReady(ctx context.Context, conn *tls.Conn, peer [32]byte, r RollbackHeartbeatRegistration) error {
	s, digest, err := observationSession(ctx, conn, peer, r, ObservationReadyALPN)
	if err != nil {
		return errOperatorStream
	}
	defer s.Close()
	var req [64]byte
	copy(req[:], digest[:])
	rand.Read(req[32:])
	if s.Write(ctx, req[:]) != nil {
		return errOperatorStream
	}
	reply, err := s.Read(ctx)
	if err != nil || !bytes.Equal(reply, req[:]) || s.window.Err() != nil {
		return errOperatorStream
	}
	return nil
}

// ServeObservationReady checks the approved registration before asking
// the independent supervisor to revalidate its stopped-node baseline.
func ServeObservationReady(ctx context.Context, conn *tls.Conn, peer [32]byte, r RollbackHeartbeatRegistration, ready func(context.Context) error) error {
	s, digest, err := observationSession(ctx, conn, peer, r, ObservationReadyALPN)
	if err != nil {
		return errOperatorStream
	}
	defer s.Close()
	if ready == nil {
		return errOperatorStream
	}
	req, err := s.Read(ctx)
	if err != nil || len(req) != 64 || !bytes.Equal(req[:32], digest[:]) || s.window.Err() != nil || ready(s.window) != nil {
		return errOperatorStream
	}
	return s.Write(ctx, req)
}
