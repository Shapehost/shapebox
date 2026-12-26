package upgradegrant

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"time"
)

const OperatorALPN = "shapebox-upgrade-operator/1"
const CustodyALPN = "shapebox-upgrade-custody/1"
const operatorFrameLimit = 16 << 10

var errOperatorStream = errors.New("upgrade operator stream unavailable")

// OperatorStream owns one sequential exchange. Its caller supplies a dedicated
// TLS connection, mutual verification and an independent peer certificate pin.
// Never reuse the connection or send administrator credentials over this link.
type OperatorStream struct {
	session *operatorSession
}

// CustodyStream carries the operator's separate pin custodian exchange.
// Distinct fields prevent a conversion to an installer registration stream.
type CustodyStream struct {
	custody *operatorSession
}

type operatorSession struct {
	conn                  *tls.Conn
	window                context.Context
	cancel                context.CancelFunc
	busy, closed, claimed atomic.Bool
	closeOnce             sync.Once
	local, peer           [32]byte
}

// OpenOperatorStream takes ownership even on failure. The original observation
// window bounds the handshake and every frame, including blocked reads.
func OpenOperatorStream(ctx context.Context, conn *tls.Conn, peer [32]byte) (*OperatorStream, error) {
	session, err := openPinnedSession(ctx, conn, peer, OperatorALPN)
	if err != nil {
		return nil, err
	}
	return &OperatorStream{session: session}, nil
}

// OpenCustodyStream takes ownership even on failure. Supply a dedicated
// connection and the independently provisioned peer pin for custody.
func OpenCustodyStream(ctx context.Context, conn *tls.Conn, peer [32]byte) (*CustodyStream, error) {
	session, err := openPinnedSession(ctx, conn, peer, CustodyALPN)
	if err != nil {
		return nil, err
	}
	return &CustodyStream{custody: session}, nil
}

func openPinnedSession(ctx context.Context, conn *tls.Conn, peer [32]byte, protocol string) (*operatorSession, error) {
	if conn == nil {
		return nil, errOperatorStream
	}
	ok := false
	defer func() {
		if !ok {
			conn.NetConn().Close()
		}
	}()
	if ctx == nil || ctx.Err() != nil || peer == ([32]byte{}) {
		return nil, errOperatorStream
	}
	until, bounded := ctx.Deadline()
	now := time.Now()
	if !bounded || !now.Before(until) {
		return nil, errOperatorStream
	}
	if limit := now.Add(180 * time.Second); limit.Before(until) {
		until = limit
	}
	handshake, done := context.WithDeadline(ctx, until)
	defer done()
	if conn.SetDeadline(until) != nil || conn.HandshakeContext(handshake) != nil {
		return nil, errOperatorStream
	}
	state := conn.ConnectionState()
	until, valid := operatorDeadline(state, peer, time.Now(), until, protocol)
	if !valid || handshake.Err() != nil || conn.SetDeadline(until) != nil {
		return nil, errOperatorStream
	}
	window, cancel := context.WithDeadline(ctx, until)
	stream := &operatorSession{conn: conn, window: window, cancel: cancel, peer: peer, local: sha256.Sum256(state.LocalCertificate[0])}
	context.AfterFunc(window, func() { stream.Close() })
	if window.Err() != nil {
		cancel()
		return nil, errOperatorStream
	}
	ok = true
	return stream, nil
}

func operatorDeadline(state tls.ConnectionState, peer [32]byte, now, until time.Time, protocol string) (time.Time, bool) {
	if !state.HandshakeComplete || state.DidResume || state.Version != tls.VersionTLS13 || state.NegotiatedProtocol != protocol ||
		len(state.LocalCertificate) == 0 || len(state.PeerCertificates) == 0 || len(state.VerifiedChains) == 0 ||
		sha256.Sum256(state.PeerCertificates[0].Raw) != peer {
		return time.Time{}, false
	}
	local, err := x509.ParseCertificate(state.LocalCertificate[0])
	if err != nil || bytes.Equal(local.RawSubjectPublicKeyInfo, state.PeerCertificates[0].RawSubjectPublicKeyInfo) ||
		now.Before(local.NotBefore) {
		return time.Time{}, false
	}
	if local.NotAfter.Before(until) {
		until = local.NotAfter
	}
	// TLS already verified the chain. Restrict its lifetime further using
	// wall time, including when a connection was handshaken before handoff.
	for _, chain := range state.VerifiedChains {
		if len(chain) == 0 || !bytes.Equal(chain[0].Raw, state.PeerCertificates[0].Raw) {
			continue
		}
		end := until
		for _, cert := range chain {
			if now.Before(cert.NotBefore) {
				end = now
				break
			}
			if cert.NotAfter.Before(end) {
				end = cert.NotAfter
			}
		}
		if now.Before(end) {
			return end, true
		}
	}
	return time.Time{}, false
}

func (s *operatorSession) Close() error {
	if s == nil {
		return nil
	}
	// Cancellation may already be closing the socket. Join that close
	// before returning ownership to the supervisor.
	var err error
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		s.cancel()
		// Avoid blocking on a TLS close alert from a stalled peer.
		err = s.conn.NetConn().Close()
	})
	return err
}

func (s *operatorSession) transfer(ctx context.Context, exchange func(*tls.Conn) error) error {
	if s == nil {
		return errOperatorStream
	}
	if ctx == nil || !s.busy.CompareAndSwap(false, true) {
		s.Close()
		return errOperatorStream
	}
	defer s.busy.Store(false)
	until, _ := s.window.Deadline()
	if end, ok := ctx.Deadline(); ok && end.Before(until) {
		until = end
	}
	if s.closed.Load() || ctx.Err() != nil || s.window.Err() != nil || !time.Now().Before(until) || s.conn.SetDeadline(until) != nil {
		s.Close()
		return errOperatorStream
	}
	stop := context.AfterFunc(ctx, func() { s.Close() })
	err := exchange(s.conn)
	if !stop() || err != nil || s.closed.Load() || ctx.Err() != nil || s.window.Err() != nil || !time.Now().Before(until) {
		s.Close()
		return errOperatorStream
	}
	return nil
}

func (s *operatorSession) Read(ctx context.Context) ([]byte, error) {
	var raw []byte
	err := s.transfer(ctx, func(conn *tls.Conn) error {
		var header [4]byte
		if _, err := io.ReadFull(conn, header[:]); err != nil {
			return err
		}
		n := binary.BigEndian.Uint32(header[:])
		if n == 0 || n > operatorFrameLimit {
			return errOperatorStream
		}
		raw = make([]byte, n)
		_, err := io.ReadFull(conn, raw)
		return err
	})
	if err != nil {
		return nil, err
	}
	return raw, nil
}

func (s *operatorSession) Write(ctx context.Context, raw []byte) error {
	return s.transfer(ctx, func(conn *tls.Conn) error {
		if len(raw) == 0 || len(raw) > operatorFrameLimit {
			return errOperatorStream
		}
		frame := make([]byte, 4+len(raw))
		binary.BigEndian.PutUint32(frame, uint32(len(raw)))
		copy(frame[4:], raw)
		if n, err := conn.Write(frame); err != nil || n != len(frame) {
			return errOperatorStream
		}
		return nil
	})
}

func (s *OperatorStream) Close() error {
	if s == nil {
		return nil
	}
	return s.session.Close()
}

func (s *OperatorStream) Read(ctx context.Context) ([]byte, error) {
	if s == nil {
		return nil, errOperatorStream
	}
	return s.session.Read(ctx)
}

func (s *OperatorStream) Write(ctx context.Context, raw []byte) error {
	if s == nil {
		return errOperatorStream
	}
	return s.session.Write(ctx, raw)
}

func (s *CustodyStream) Close() error {
	if s == nil {
		return nil
	}
	return s.custody.Close()
}

func (s *CustodyStream) Read(ctx context.Context) ([]byte, error) {
	if s == nil {
		return nil, errOperatorStream
	}
	return s.custody.Read(ctx)
}

func (s *CustodyStream) Write(ctx context.Context, raw []byte) error {
	if s == nil {
		return errOperatorStream
	}
	return s.custody.Write(ctx, raw)
}

// ReserveRegistration reserves this stream for exactly one registration. Neither endpoint
// may reuse the enrolled node certificate as a coordination identity.
func (s *OperatorStream) ReserveRegistration(r CoordinationRegistration) bool {
	if s == nil || s.session == nil || s.session.closed.Load() || s.session.window.Err() != nil || !r.Valid() || !s.session.claimed.CompareAndSwap(false, true) {
		return false
	}
	var certificate [32]byte
	if r.Forward != nil {
		certificate = r.Forward.Certificate
	} else {
		certificate = r.Rollback.Certificate
	}
	return certificate != s.session.peer && certificate != s.session.local
}
