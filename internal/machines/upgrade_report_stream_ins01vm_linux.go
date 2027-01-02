//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01fleet && ins01report && !ins01rollback && !ins01interrupt

package machines

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"sync/atomic"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Both endpoints must be independently verified inherited socketpair ends.
// The inspector selects the installation before the authenticated heartbeat.
// The challenge binds one review. It does not authenticate either endpoint.
type INS01ReportStream struct {
	conn     *net.UnixConn
	parent   context.Context
	observed UpgradeReportObservation
	until    time.Time
	phase    atomic.Uint32
	self     *INS01ReportStream
}

type ins01ReportChallenge struct {
	Nonce [32]byte
	Until int64
	Body  []byte
}

type ins01ReportOffer struct {
	Nonce             [32]byte
	Until             int64
	Digest            string
	Envelope, Receipt []byte
}

func (o ins01ReportOffer) matches(q ins01ReportChallenge, r upgradegrant.Terminal) bool {
	return o.Nonce == q.Nonce && o.Until <= q.Until && time.Now().UnixNano() < o.Until &&
		o.Digest == upgradeHistoryHash(q.Body) && len(o.Envelope) > 0 && len(o.Envelope) <= 16<<10 &&
		len(o.Receipt) > 0 && len(o.Receipt) <= 16<<10 && upgradeHistoryHash(o.Envelope) == r.Authorization &&
		upgradeHistoryHash(o.Receipt) == r.Receipt
}

// One exact, length-prefixed document per turn. Two 16 KiB records in
// base64 and the challenge metadata fit in a 48 KiB evidence frame.
func writeINS01Report(c *net.UnixConn, v any) bool {
	raw, err := json.Marshal(v)
	if err != nil || len(raw) > 48<<10 {
		return false
	}
	frame := binary.BigEndian.AppendUint32(nil, uint32(len(raw)))
	n, err := c.Write(append(frame, raw...))
	return err == nil && n == len(raw)+4
}

func readINS01Report(c *net.UnixConn, limit uint32, v any) bool {
	var header [4]byte
	prefix := header[:]
	if _, registration := v.(*UpgradeReportObservation); registration {
		// The control plane starts before the install. Once registration
		// begins, an incomplete frame must not hold that listener open.
		if _, err := io.ReadFull(c, prefix[:1]); err != nil || c.SetReadDeadline(time.Now().Add(2*time.Second)) != nil {
			return false
		}
		prefix = prefix[1:]
	}
	if _, err := io.ReadFull(c, prefix); err != nil {
		return false
	}
	n := binary.BigEndian.Uint32(header[:])
	if n == 0 || n > limit {
		return false
	}
	raw := make([]byte, n)
	if _, err := io.ReadFull(c, raw); err != nil || json.Unmarshal(raw, v) != nil {
		return false
	}
	canonical, err := json.Marshal(v)
	return err == nil && bytes.Equal(canonical, raw)
}

func ins01ReportEOF(c *net.UnixConn) bool {
	var extra [1]byte
	n, err := c.Read(extra[:])
	return n == 0 && err == io.EOF
}

// ReceiveINS01ReportInspection waits for the supervisor independently of
// the heartbeat request. The caller cancels or closes the connection if
// no matching request arrives. There is no second registration.
func ReceiveINS01ReportInspection(ctx context.Context, conn *net.UnixConn) (*INS01ReportStream, error) {
	if ctx == nil || conn == nil || ctx.Err() != nil {
		return nil, ErrInvalid
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	s := &INS01ReportStream{conn: conn, parent: ctx}
	if !readINS01Report(conn, 4096, &s.observed) || !s.observed.Valid() || ctx.Err() != nil {
		conn.Close()
		return nil, ErrConflict
	}
	s.until = time.Now().Add(75 * time.Second)
	s.self = s
	return s, nil
}

func (s *INS01ReportStream) Observation() UpgradeReportObservation {
	if s == nil || s.self != s {
		return UpgradeReportObservation{}
	}
	return s.observed
}

// Inspect receives only the original service_upgrade bytes. Keep the
// installer waiting under its locks until the database callback returns.
// No acknowledgement is released until the independent post-check passes.
func (s *INS01ReportStream) Inspect(ctx context.Context, body []byte, commit func(context.Context, string, []byte, []byte) error) error {
	if s == nil || s.self != s || !s.phase.CompareAndSwap(0, 1) {
		return ErrConflict
	}
	c := s.conn
	defer func() {
		if s.phase.Load() == 1 {
			c.Close()
		}
	}()
	report, ok := upgradegrant.ParseTerminal(body)
	if ctx == nil || commit == nil || !ok || report != s.observed.Report || s.parent.Err() != nil || !time.Now().Before(s.until) {
		return ErrConflict
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	defer context.AfterFunc(s.parent, cancel)()
	defer context.AfterFunc(ctx, func() { c.Close() })()
	end, _ := ctx.Deadline()
	q := ins01ReportChallenge{Until: end.UnixNano(), Body: bytes.Clone(body)}
	rand.Read(q.Nonce[:])
	var o ins01ReportOffer
	if ctx.Err() != nil || c.SetDeadline(end) != nil || !writeINS01Report(c, q) ||
		!readINS01Report(c, 48<<10, &o) || !o.matches(q, report) {
		return ErrConflict
	}
	s.until = time.Unix(0, o.Until)
	step, expire := context.WithDeadline(ctx, s.until)
	defer expire()
	if step.Err() != nil || c.SetDeadline(s.until) != nil {
		return ErrConflict
	}
	if err := ins01ReportCommit(step, c, o, commit); err != nil {
		return err
	}
	if step.Err() != nil || s.parent.Err() != nil || !time.Now().Before(s.until) {
		return ErrConflict
	}
	s.phase.Store(2)
	return nil
}

// Any input before storage returns, including EOF on observation loss,
// invalidates a blocked commit. Only after commit send a new random token.
// The installed inspector echoes it after its final checks and half-closes.
func ins01ReportCommit(ctx context.Context, c *net.UnixConn, o ins01ReportOffer, commit func(context.Context, string, []byte, []byte) error) error {
	step, cancel := context.WithCancel(ctx)
	defer cancel()
	var returned atomic.Bool
	checked := make(chan [32]byte, 1)
	go func() {
		var echo [32]byte
		_, err := io.ReadFull(c, echo[:1])
		if err == nil && returned.Load() {
			if _, err = io.ReadFull(c, echo[1:]); err == nil && ins01ReportEOF(c) {
				checked <- echo
				return
			}
		}
		cancel()
		checked <- [32]byte{}
	}()
	if err := commit(step, o.Digest, o.Envelope, o.Receipt); err != nil || step.Err() != nil {
		c.Close()
		<-checked
		if err != nil {
			return err
		}
		return ErrConflict
	}
	var token [32]byte
	rand.Read(token[:])
	returned.Store(true)
	n, err := c.Write(token[:])
	if err != nil || n != len(token) {
		c.Close()
	}
	if echo := <-checked; err != nil || n != len(token) || echo != token || step.Err() != nil {
		return ErrConflict
	}
	return nil
}

// Finish forwards only the authenticated result returned by the reader.
func (s *INS01ReportStream) Finish(ctx context.Context, ack upgradegrant.SettlementAck) error {
	if s == nil || s.self != s || !s.phase.CompareAndSwap(2, 3) {
		return ErrConflict
	}
	c := s.conn
	defer c.Close()
	if ctx == nil || ctx.Err() != nil || s.parent.Err() != nil || !time.Now().Before(s.until) ||
		!ack.Matches(s.observed.Node, s.observed.Report) {
		return ErrConflict
	}
	defer context.AfterFunc(ctx, func() { c.Close() })()
	defer context.AfterFunc(s.parent, func() { c.Close() })()
	if !writeINS01Report(c, ack) || c.CloseWrite() != nil || ctx.Err() != nil || s.parent.Err() != nil || !time.Now().Before(s.until) {
		return ErrConflict
	}
	return nil
}

// SendINS01ReportInspection runs in the independent installation supervisor.
// The socket carries only the public pins and observations for this attempt.
func SendINS01ReportInspection(ctx context.Context, conn *net.UnixConn, obs UpgradeReportObservation, inspect UpgradeReportInspection) (upgradegrant.SettlementAck, error) {
	var zero, ack upgradegrant.SettlementAck
	if conn == nil {
		return zero, ErrInvalid
	}
	defer conn.Close()
	if ctx == nil || ctx.Err() != nil || !obs.Valid() || inspect == nil {
		return zero, ErrInvalid
	}
	defer context.AfterFunc(ctx, func() { conn.Close() })()
	var q ins01ReportChallenge
	if conn.SetDeadline(time.Now().Add(75*time.Second)) != nil || !writeINS01Report(conn, obs) || !readINS01Report(conn, 24<<10, &q) {
		return zero, ErrConflict
	}
	end := time.Unix(0, q.Until)
	report, ok := upgradegrant.ParseTerminal(q.Body)
	if !ok || report != obs.Report || q.Nonce == ([32]byte{}) || !time.Now().Before(end) || end.After(time.Now().Add(8*time.Second)) {
		return zero, ErrConflict
	}
	step, cancel := context.WithDeadline(ctx, end)
	defer cancel()
	defer context.AfterFunc(step, func() { conn.Close() })()
	if step.Err() != nil || conn.SetDeadline(end) != nil {
		return zero, ErrConflict
	}
	var used atomic.Bool
	done := make(chan [32]byte, 1)
	offer := func(locked context.Context, digest string, envelope, receipt []byte) error {
		if !used.CompareAndSwap(false, true) {
			cancel()
			return ErrConflict
		}
		var token [32]byte
		defer func() { done <- token }()
		if locked == nil || locked.Err() != nil || step.Err() != nil {
			return ErrConflict
		}
		until, bounded := locked.Deadline()
		if !bounded {
			return ErrConflict
		}
		if until.After(end) {
			until = end
		}
		o := ins01ReportOffer{q.Nonce, until.UnixNano(), digest, envelope, receipt}
		defer context.AfterFunc(locked, func() { conn.Close() })()
		if !o.matches(q, obs.Report) || conn.SetDeadline(until) != nil || !writeINS01Report(conn, o) {
			return ErrConflict
		}
		var proof [32]byte
		if _, err := io.ReadFull(conn, proof[:]); err != nil || proof == ([32]byte{}) || locked.Err() != nil || step.Err() != nil {
			return ErrConflict
		}
		token = proof
		return nil
	}
	err := inspect(step, bytes.Clone(q.Body), offer)
	if used.CompareAndSwap(false, true) {
		return zero, ErrConflict
	}
	var token [32]byte
	select {
	case token = <-done:
	default:
		// Reject a detached callback and join it before returning.
		cancel()
		conn.Close()
		<-done
		return zero, ErrConflict
	}
	if err != nil {
		return zero, err
	}
	if token == ([32]byte{}) || step.Err() != nil {
		return zero, ErrConflict
	}
	if n, err := conn.Write(token[:]); err != nil || n != len(token) || conn.CloseWrite() != nil ||
		!readINS01Report(conn, 1024, &ack) || !ins01ReportEOF(conn) || !ack.Matches(obs.Node, obs.Report) || step.Err() != nil {
		return zero, ErrConflict
	}
	return ack, nil
}
