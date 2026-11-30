package streamdriver

import (
	"context"
	"fmt"
	"io"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
)

// wsStream is the byte stream of a binary WebSocket, like websocket.NetConn,
// except that it keeps the error that ended the stream verbatim. NetConn
// turns a 1000 or 1001 close into io.EOF, and the connection answers every
// later read with net.ErrClosed, so a server_shutdown (1001) or any typed
// close would otherwise be lost.
//
// A message reader stays bound to the context it was opened with, so reads
// use one context for the stream's life; bound limits each step instead by
// closing the connection when the step's time runs out or the caller's
// context ends, and the stream then reports that cause.
type wsStream struct {
	ws      *websocket.Conn
	r       io.Reader
	err     error
	expired atomic.Bool
	// ended holds the caller context's error once it ended.
	ended atomic.Pointer[error]
}

func newStream(ws *websocket.Conn) *wsStream { return &wsStream{ws: ws} }

// bound limits the operations until the returned stop is called.
func (s *wsStream) bound(ctx context.Context, d time.Duration) (stop func()) {
	t := time.AfterFunc(d, func() { s.expired.Store(true); s.ws.CloseNow() })
	unhook := context.AfterFunc(ctx, func() { e := ctx.Err(); s.ended.Store(&e); s.ws.CloseNow() })
	return func() { t.Stop(); unhook() }
}

// cause replaces the error a bound produced with its reason.
func (s *wsStream) cause(err error) error {
	if e := s.ended.Load(); e != nil {
		return fmt.Errorf("stream: %w", *e)
	}
	switch {
	case s.expired.Load():
		return fmt.Errorf("stream: %w", context.DeadlineExceeded)
	}
	return err
}

func (s *wsStream) Read(p []byte) (int, error) {
	for {
		if s.err != nil {
			return 0, s.err
		}
		if s.r == nil {
			kind, r, err := s.ws.Reader(context.Background())
			if err != nil {
				s.err = s.cause(err)
				return 0, s.err
			}
			if kind != websocket.MessageBinary {
				s.err = errProtocol
				return 0, errProtocol
			}
			s.r = r
		}
		n, err := s.r.Read(p)
		if err == io.EOF {
			s.r = nil
			if n == 0 {
				continue
			}
			return n, nil
		}
		if err != nil {
			s.err = s.cause(err)
			return n, s.err
		}
		return n, nil
	}
}

func (s *wsStream) Write(p []byte) (int, error) {
	if err := s.ws.Write(context.Background(), websocket.MessageBinary, p); err != nil {
		return 0, s.cause(err)
	}
	return len(p), nil
}
