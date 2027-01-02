package machines

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/binary"
	"encoding/json/v2"
	"io"
	"net"
	"sync/atomic"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

const (
	rebootReadWindow   = 4 * time.Second
	rebootRequestLimit = 2048
	// The two PostgreSQL documents are at most 16 and 64 KiB before base64.
	rebootReplyLimit = 112 << 10
)

type rebootReadRequest struct {
	Number uint64
	Nonce  [32]byte
	Until  int64
	Scope  RebootObservationScope
}

type rebootReadReply struct {
	Request     rebootReadRequest
	Observation RebootObservation
}

// Each frame contains exactly one canonical document. Keep the original
// capabilities and receipt as bytes, including whitespace and nullability.
func writeRebootFrame(w io.Writer, limit int, value any) bool {
	raw, err := json.Marshal(value, json.FormatNilSliceAsNull(true))
	if err != nil || len(raw) > limit {
		return false
	}
	frame := binary.BigEndian.AppendUint32(nil, uint32(len(raw)))
	n, err := w.Write(append(frame, raw...))
	return err == nil && n == 4+len(raw)
}

func readRebootFrame(r io.Reader, limit uint32, value any) bool {
	var header [4]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return false
	}
	size := binary.BigEndian.Uint32(header[:])
	if size == 0 || size > limit {
		return false
	}
	raw := make([]byte, size)
	if _, err := io.ReadFull(r, raw); err != nil || json.Unmarshal(raw, value, json.RejectUnknownMembers(true)) != nil {
		return false
	}
	canonical, err := json.Marshal(value, json.FormatNilSliceAsNull(true))
	return err == nil && bytes.Equal(canonical, raw)
}

func (r RebootObservation) streamValid(s RebootObservationScope) bool {
	if r.Sequence < 1 || r.Epoch < 1 || r.At.Location() != time.UTC || r.Heartbeat.Location() != time.UTC ||
		r.Heartbeat.IsZero() || r.At.Before(r.Heartbeat) || !r.At.Before(s.CertificateExpires) || len(r.Receipt) > 64<<10 {
		return false
	}
	for _, v := range [...]sql.NullTime{r.Issued, r.Expires, r.Accepted, r.ValidUntil} {
		if v.Valid == v.Time.IsZero() || v.Time.Location() != time.UTC {
			return false
		}
	}
	generation, invocation, ok := upgradegrant.ParseQualificationCapabilities(r.Capabilities)
	return ok && generation == r.Generation && invocation == r.Invocation && r.qualificationMatches(s.SourceGeneration)
}

// ServeRebootObservation serves one inherited stream from the trusted
// supervisor. The caller verifies the endpoints, pool and authorization,
// maintains parent liveness and closes the socket on return. A clean EOF
// between completed exchanges ends the observation without a settlement.
func ServeRebootObservation(ctx context.Context, db *sql.DB, conn *net.UnixConn, authorizationSHA256 string, live func() bool) error {
	if db == nil {
		return ErrInvalid
	}
	return serveRebootObservation(ctx, conn, authorizationSHA256, live, func(step context.Context, scope RebootObservationScope) (RebootObservation, error) {
		return ReadRebootObservation(step, db, scope)
	})
}

type rebootReadFunc func(context.Context, RebootObservationScope) (RebootObservation, error)

func serveRebootObservation(ctx context.Context, c *net.UnixConn, auth string, live func() bool, read rebootReadFunc) error {
	if ctx == nil || c == nil || !commandHash.MatchString(auth) || live == nil || read == nil {
		return ErrInvalid
	}
	defer context.AfterFunc(ctx, func() { c.SetDeadline(time.Now()) })()
	in := bufio.NewReader(c)
	var pinned RebootObservationScope
	var last [32]byte
	for number := uint64(1); number != 0; number++ {
		// Waiting for the next poll may span service startup. Once its first
		// byte arrives, even a truncated request has a short fixed deadline.
		idle, _ := ctx.Deadline()
		if c.SetReadDeadline(idle) != nil || ctx.Err() != nil {
			return ErrConflict
		}
		if _, err := in.Peek(1); err != nil {
			if err == io.EOF && number > 1 && ctx.Err() == nil {
				return nil
			}
			return ErrConflict
		}
		end := time.Now().Add(rebootReadWindow)
		var q rebootReadRequest
		if c.SetReadDeadline(end) != nil || ctx.Err() != nil || !readRebootFrame(in, rebootRequestLimit, &q) ||
			q.Number != number || q.Nonce == [32]byte{} || q.Nonce == last || !q.Scope.Valid() ||
			q.Scope.AuthorizationSHA256 != auth || number > 1 && q.Scope != pinned ||
			q.Until > end.UnixNano() || q.Until <= time.Now().UnixNano() {
			return ErrConflict
		}
		pinned, last = q.Scope, q.Nonce
		step, cancel := context.WithDeadline(ctx, time.Unix(0, q.Until))
		ok := sendRebootObservation(step, c, q, live, read)
		cancel()
		if !ok {
			return ErrConflict
		}
	}
	return ErrConflict
}

func sendRebootObservation(ctx context.Context, c *net.UnixConn, q rebootReadRequest, live func() bool, read rebootReadFunc) bool {
	end, _ := ctx.Deadline()
	if c.SetWriteDeadline(end) != nil || ctx.Err() != nil || !live() || upgradeRestoreDeadline(ctx) != nil {
		return false
	}
	r, err := read(ctx, q.Scope)
	if err != nil || upgradeRestoreDeadline(ctx) != nil {
		return false
	}
	r.At, r.Heartbeat = r.At.UTC(), r.Heartbeat.UTC()
	r.Issued.Time, r.Expires.Time = r.Issued.Time.UTC(), r.Expires.Time.UTC()
	r.Accepted.Time, r.ValidUntil.Time = r.Accepted.Time.UTC(), r.ValidUntil.Time.UTC()
	return r.streamValid(q.Scope) && live() && upgradeRestoreDeadline(ctx) == nil &&
		writeRebootFrame(c, rebootReplyLimit, rebootReadReply{q, r}) && upgradeRestoreDeadline(ctx) == nil
}

// RebootObserver performs serial reads for a single frozen installation.
// The caller retains ownership of the inherited, verified socketpair end.
type RebootObserver struct {
	self   *RebootObserver
	conn   *net.UnixConn
	scope  RebootObservationScope
	number uint64
	state  atomic.Uint32 // idle, reading, failed
}

func NewRebootObserver(conn *net.UnixConn, scope RebootObservationScope) (*RebootObserver, error) {
	if conn == nil || !scope.Valid() {
		return nil, ErrInvalid
	}
	o := &RebootObserver{conn: conn, scope: scope}
	o.self = o
	return o, nil
}

func (o *RebootObserver) fail() {
	if o.state.Swap(2) != 2 {
		o.conn.SetDeadline(time.Now())
		o.conn.CloseWrite()
	}
}

// Read binds one observation to a fresh request, including the exact scope
// and deadline. Concurrent reads and failed exchanges end the stream.
func (o *RebootObserver) Read(ctx context.Context) (RebootObservation, error) {
	var zero RebootObservation
	if o == nil || o.self != o {
		return zero, ErrInvalid
	}
	if ctx == nil || !o.state.CompareAndSwap(0, 1) {
		o.fail()
		return zero, ErrConflict
	}
	step, cancel := context.WithTimeout(ctx, rebootReadWindow)
	defer cancel()
	end, _ := step.Deadline()
	o.number++
	q := rebootReadRequest{Number: o.number, Scope: o.scope, Until: end.UnixNano()}
	rand.Read(q.Nonce[:])
	stop := context.AfterFunc(step, o.fail)
	defer stop()
	var reply rebootReadReply
	if q.Number == 0 || o.conn.SetDeadline(end) != nil || o.state.Load() != 1 || step.Err() != nil ||
		!writeRebootFrame(o.conn, rebootRequestLimit, q) || !readRebootFrame(o.conn, rebootReplyLimit, &reply) ||
		reply.Request != q || !reply.Observation.streamValid(o.scope) || !stop() ||
		upgradeRestoreDeadline(step) != nil || !o.state.CompareAndSwap(1, 0) {
		o.fail()
		return zero, ErrConflict
	}
	return reply.Observation, nil
}
