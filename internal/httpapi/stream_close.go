package httpapi

import (
	"bufio"
	"context"
	"errors"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/noderelay"
)

// streamClose is the typed close frame that ends an upgraded browser stream
// (desktop, terminal, file stream). The code is in the RFC 6455 private range
// 4000–4999; where an HTTP status fits, the last three digits follow it. The
// reason is a short, stable, machine-readable token. Both are a public
// contract: docs/operator/stream-close-reasons.md lists them and the dashboard
// maps each to a message and a reconnect rule.
//
// Information boundary: refusals before the WebSocket upgrade (origin,
// cookie, authentication, rate limit, resource authorization and stream pool
// capacity) keep their HTTP responses unchanged. Every typed reason below is
// sent only after the gateway authenticated the principal and authorized the
// resource for it; a reason other than "unauthorized" is chosen only from a
// store result that was itself produced after the principal's ownership of the
// resource was re-checked. Foreign, unknown and unauthorized resources or
// tickets are one indistinguishable "unauthorized".
type streamClose struct {
	Code   websocket.StatusCode
	Reason string
}

var (
	closeSessionEnded       = streamClose{4000, "session_ended"}
	closeIdle               = streamClose{4001, "idle_timeout"}
	closeInvalidMessage     = streamClose{4002, "invalid_message"}
	closeRelayEnded         = streamClose{4003, "relay_ended"}
	closeUnauthorized       = streamClose{4401, "unauthorized"}
	closeRevoked            = streamClose{4403, "revoked"}
	closeAttachmentBusy     = streamClose{4409, "attachment_busy"}
	closeTicketExpired      = streamClose{4410, "ticket_expired"}
	closeTicketUsed         = streamClose{4411, "ticket_used"}
	closeGenerationMismatch = streamClose{4412, "generation_mismatch"}
	closeSessionUnavailable = streamClose{4422, "session_unavailable"}
	closeCapacity           = streamClose{4429, "capacity"}
	closeServerError        = streamClose{4500, "server_error"}
	closeNodeUnavailable    = streamClose{4503, "node_unavailable"}
	closeNodeTimeout        = streamClose{4504, "node_timeout"}
	closeServerShutdown     = streamClose{websocket.StatusGoingAway, "server_shutdown"}
)

// streamCloseReasons is the complete documented set, in documentation order.
var streamCloseReasons = []streamClose{
	closeSessionEnded, closeIdle, closeInvalidMessage, closeRelayEnded,
	closeUnauthorized, closeRevoked, closeAttachmentBusy, closeTicketExpired,
	closeTicketUsed, closeGenerationMismatch, closeSessionUnavailable,
	closeCapacity, closeServerError, closeNodeUnavailable, closeNodeTimeout,
	closeServerShutdown,
}

// streamRefusal maps a store error from an attach, authorize or renew call to
// its close reason. Typed refusals are tested first because each wraps
// machines.ErrConflict.
func streamRefusal(e error) streamClose {
	switch {
	case errors.Is(e, machines.ErrAttachmentBusy):
		return closeAttachmentBusy
	case errors.Is(e, machines.ErrTicketExpired):
		return closeTicketExpired
	case errors.Is(e, machines.ErrTicketUsed):
		return closeTicketUsed
	case errors.Is(e, machines.ErrStreamRevoked):
		return closeRevoked
	case errors.Is(e, machines.ErrStreamEnded):
		return closeSessionEnded
	case errors.Is(e, machines.ErrGenerationChanged):
		return closeGenerationMismatch
	case errors.Is(e, machines.ErrUnauthorized), errors.Is(e, machines.ErrInvalid), errors.Is(e, auth.ErrUnauthorized):
		return closeUnauthorized
	case errors.Is(e, machines.ErrQuotaExceeded), errors.Is(e, machines.ErrNoCapacity):
		return closeCapacity
	case errors.Is(e, machines.ErrConflict):
		return closeSessionUnavailable
	}
	return closeServerError
}

// nodeOpenRefusal maps a failed node open call to its close reason: capacity
// when the node refused the stream because its project holds its node relay
// share (the relay's ErrCapacity; it depends only on that project's own
// streams on the node), node_unavailable for every other failure, including
// the node's global bound, so no other project's usage is revealed.
func nodeOpenRefusal(e, capacity error) streamClose {
	if errors.Is(e, capacity) {
		return closeCapacity
	}
	return nodeCallFailure(e)
}

// nodeCallFailure maps a failed node call for a stream (open or renewal) that
// is not a typed refusal: node_timeout when the node's relay connection is
// live but did not answer this call within the broker's bound
// (noderelay.ErrAnswerTimeout; only this stream ends, the node's other streams
// continue, and a new attempt may succeed), node_unavailable otherwise.
func nodeCallFailure(e error) streamClose {
	if errors.Is(e, noderelay.ErrAnswerTimeout) {
		return closeNodeTimeout
	}
	return closeNodeUnavailable
}

// streamCloseGrace bounds how long a typed close waits for the peer's echo
// before the transport is torn down. The close frame itself is written first;
// once it is sent no further data frame reaches the browser.
const streamCloseGrace = 500 * time.Millisecond

// streamCloser sends at most one typed close frame for a browser stream; the
// first reason wins. It is safe for concurrent use by the handler, its
// maintenance goroutines and relay teardown.
//
// coder/websocket drops the connection without a close frame when a read
// context ends, and Close otherwise waits up to 10 s for the peer. So the
// closer writes the frame through Close and then closes the hijacked transport
// after at most streamCloseGrace. Callers that cancel a read context must call
// close first.
type streamCloser struct {
	once    sync.Once
	c       *websocket.Conn
	raw     func() net.Conn
	mu      sync.Mutex
	pending *streamClose
	sent    *streamClose
}

// prefer records r as the reason the next close sends, whatever reason that
// close is called with, unless a reason was already recorded or sent. A
// maintenance goroutine uses it before it tears the node side down, so the
// relay teardown that follows sends r rather than relay_ended.
func (s *streamCloser) prefer(r streamClose) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pending == nil && s.sent == nil {
		s.pending = &r
	}
}

// reasonOr returns the reason already sent, or fallback.
func (s *streamCloser) reasonOr(fallback streamClose) streamClose {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sent != nil {
		return *s.sent
	}
	return fallback
}

func (s *streamCloser) close(r streamClose) {
	s.once.Do(func() {
		s.mu.Lock()
		if s.pending != nil {
			r = *s.pending
		}
		s.sent = &r
		s.mu.Unlock()
		done := make(chan struct{})
		go func() {
			defer close(done)
			s.c.Close(r.Code, r.Reason)
		}()
		t := time.NewTimer(streamCloseGrace)
		defer t.Stop()
		select {
		case <-done:
		case <-t.C:
		}
		if raw := s.raw(); raw != nil {
			raw.Close()
		}
	})
}

// closeAfter sends r if the returned stop function is not called within d.
// Reads that use it run without a context deadline, so the deadline produces
// a close frame instead of a silent transport close.
func (s *streamCloser) closeAfter(d time.Duration, r streamClose) func() bool {
	return time.AfterFunc(d, func() { s.close(r) }).Stop
}

// shutdownOr reports server_shutdown when the gateway's lifetime context has
// ended and fallback otherwise.
func shutdownOr(lifetime context.Context, fallback streamClose) streamClose {
	if lifetime.Err() != nil {
		return closeServerShutdown
	}
	return fallback
}

// hijackRecorder remembers the transport websocket.Accept hijacks, so a typed
// close can bound its handshake by closing the transport.
type hijackRecorder struct {
	http.ResponseWriter
	mu   sync.Mutex
	conn net.Conn
}

// findHijacker follows the same Unwrap chain websocket.Accept follows.
func findHijacker(rw http.ResponseWriter) (http.Hijacker, bool) {
	for {
		switch t := rw.(type) {
		case http.Hijacker:
			return t, true
		case interface{ Unwrap() http.ResponseWriter }:
			rw = t.Unwrap()
		default:
			return nil, false
		}
	}
}

func (h *hijackRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hj, ok := findHijacker(h.ResponseWriter)
	if !ok {
		return nil, nil, errors.New("http.ResponseWriter does not implement http.Hijacker")
	}
	c, b, e := hj.Hijack()
	h.mu.Lock()
	h.conn = c
	h.mu.Unlock()
	return c, b, e
}
func (h *hijackRecorder) Unwrap() http.ResponseWriter { return h.ResponseWriter }
func (h *hijackRecorder) transport() net.Conn {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.conn
}

// acceptBrowserStream upgrades an authorized browser stream and returns its
// connection with the closer every exit path uses.
func acceptBrowserStream(w http.ResponseWriter, r *http.Request, protocol string) (*websocket.Conn, *streamCloser, error) {
	opts := &websocket.AcceptOptions{Subprotocols: []string{protocol}, CompressionMode: websocket.CompressionDisabled}
	if _, ok := findHijacker(w); !ok {
		// Keep Accept's own refusal (501) for a writer that cannot hijack.
		_, e := websocket.Accept(w, r, opts)
		if e == nil {
			e = errors.New("websocket accepted without a hijacker")
		}
		return nil, nil, e
	}
	rec := &hijackRecorder{ResponseWriter: w}
	c, e := websocket.Accept(rec, r, opts)
	if e != nil {
		return nil, nil, e
	}
	return c, &streamCloser{c: c, raw: rec.transport}, nil
}

// closingConn sends the closer's reason (or fallback) before a relay tears
// the browser stream down, so relay-internal closes are typed too.
type closingConn struct {
	net.Conn
	closer   *streamCloser
	fallback streamClose
}

func (c closingConn) Close() error {
	c.closer.close(c.fallback)
	return c.Conn.Close()
}
