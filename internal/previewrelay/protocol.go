// Package previewrelay carries bounded preview control and separately paired
// binary streams. It never shares terminal RPC slots or transports.
package previewrelay

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestpreview"
	"github.com/coder/websocket"
	"io"
	"net"
	"reflect"
	"regexp"
	"sync"
	"time"
)

const ControlProtocol = "agents-cloud-node-preview-v1"
const DataProtocol = "agents-cloud-node-preview-data-v1"
const MaxControl = 16 << 10
const MaxChunk = 32 << 10

// DataCapacity bounds the node preview data connections one control-plane
// process accepts (internal/httpapi). Every proxied preview stream holds one,
// so the preview gateway caps a project at the project share of this pool.
const DataCapacity = 16

var hex32 = regexp.MustCompile(`^[0-9a-f]{32}$`)
var hex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)
var ErrUnavailable = errors.New("preview relay unavailable")

type Request struct {
	ID        string                  `json:"id"`
	Sequence  uint64                  `json:"sequence"`
	Discovery *guestpreview.Discovery `json:"discovery,omitempty"`
	Open      *guestpreview.Open      `json:"open,omitempty"`
	Renew     *guestpreview.Renew     `json:"renew,omitempty"`
	Close     string                  `json:"close,omitempty"`
	Nonce     string                  `json:"nonce,omitempty"`
	Grant     executiongrant.Grant    `json:"grant"`
}
type Response struct {
	ID            string                        `json:"id"`
	Discovery     *guestpreview.DiscoveryResult `json:"discovery,omitempty"`
	RequestSHA256 string                        `json:"request_sha256"`
	OK            bool                          `json:"ok"`
}
type DataHello struct {
	Nonce         string `json:"nonce"`
	AttachmentID  string `json:"attachment_id"`
	RequestSHA256 string `json:"request_sha256"`
}

type DataAck struct {
	Ready         bool   `json:"ready"`
	Nonce         string `json:"nonce"`
	AttachmentID  string `json:"attachment_id"`
	RequestSHA256 string `json:"request_sha256"`
}

func (a DataAck) ValidFor(h DataHello) bool {
	return a.Ready && hex64.MatchString(h.Nonce) && hex32.MatchString(h.AttachmentID) && hex64.MatchString(h.RequestSHA256) && a.Nonce == h.Nonce && a.AttachmentID == h.AttachmentID && a.RequestSHA256 == h.RequestSHA256
}

func (q Request) Binding() (string, string, error) {
	n := 0
	var node, hash string
	var e error
	if q.Discovery != nil {
		n++
		node = q.Discovery.NodeID
		hash, e = q.Discovery.SHA256()
	}
	if q.Open != nil {
		n++
		node = q.Open.Identity.NodeID
		hash, e = q.Open.SHA256()
	}
	if q.Renew != nil {
		n++
		node = q.Renew.Identity.NodeID
		hash, e = q.Renew.SHA256()
	}
	if q.Close != "" {
		n++
		if !hex32.MatchString(q.Close) {
			return "", "", ErrUnavailable
		}
		hash = q.Close
	}
	if n != 1 || e != nil || !hex32.MatchString(q.ID) || q.Sequence == 0 || q.Open != nil && !hex64.MatchString(q.Nonce) || q.Open == nil && q.Nonce != "" {
		return "", "", ErrUnavailable
	}
	return node, hash, nil
}
func ReadJSON(ctx context.Context, c *websocket.Conn, v any) error {
	c.SetReadLimit(MaxControl)
	kind, b, e := c.Read(ctx)
	if e != nil {
		return e
	}
	return decodeJSON(kind, b, v)
}

// decodeJSON is the strict control decoder behind ReadJSON, separate from the
// socket so that it can be fuzzed (SEC-14).
func decodeJSON(kind websocket.MessageType, b []byte, v any) error {
	if kind != websocket.MessageText || len(b) > MaxControl {
		return ErrUnavailable
	}
	target := reflect.ValueOf(v)
	if target.Kind() != reflect.Pointer || target.IsNil() {
		return ErrUnavailable
	}
	fresh := reflect.New(target.Elem().Type())
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(fresh.Interface()) != nil || d.Decode(&struct{}{}) != io.EOF {
		return ErrUnavailable
	}
	target.Elem().Set(fresh.Elem())
	return nil
}
func WriteJSON(ctx context.Context, c *websocket.Conn, v any) error {
	b, e := json.Marshal(v)
	if e != nil || len(b) > MaxControl {
		return ErrUnavailable
	}
	return c.Write(ctx, websocket.MessageText, b)
}

// Stream paces at 2 MiB/s per direction with a 64 KiB burst. Only fixed
// chunks are retained while pacing; cancellation interrupts token waits.
func Stream(ctx context.Context, c *websocket.Conn) net.Conn {
	ctx, cancel := context.WithCancel(ctx)
	conn := websocket.NetConn(ctx, c, websocket.MessageBinary)
	c.SetReadLimit(64 << 10) // NetConn disables the limit; restore it after construction.
	return &boundedConn{Conn: conn, ctx: ctx, cancel: cancel, last: time.Now(), socket: c}
}

type pace struct {
	mu   sync.Mutex
	next time.Time
}

func (p *pace) wait(ctx context.Context, n int) error {
	if n <= 0 {
		return nil
	}
	const rate = 2 << 20
	const burst = 64 << 10
	p.mu.Lock()
	now := time.Now()
	floor := now.Add(-time.Duration(burst) * time.Second / rate)
	if p.next.Before(floor) {
		p.next = floor
	}
	p.next = p.next.Add(time.Duration(n) * time.Second / rate)
	delay := time.Until(p.next)
	p.mu.Unlock()
	if delay <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

type boundedConn struct {
	net.Conn
	socket              *websocket.Conn
	ctx                 context.Context
	cancel              context.CancelFunc
	readPace, writePace pace
	mu                  sync.Mutex
	last                time.Time
}

func (c *boundedConn) touch(n int) {
	if n > 0 {
		c.mu.Lock()
		c.last = time.Now()
		c.mu.Unlock()
	}
}
func (c *boundedConn) Close() error {
	c.cancel()
	if c.socket != nil {
		c.socket.CloseNow()
	}
	return c.Conn.Close()
}
func Idle(c net.Conn, d time.Duration) bool {
	v, ok := c.(*boundedConn)
	if !ok {
		return false
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	return time.Since(v.last) >= d
}
func (c *boundedConn) Read(p []byte) (int, error) {
	if len(p) > MaxChunk {
		p = p[:MaxChunk]
	}
	n, e := c.Conn.Read(p)
	if x := c.readPace.wait(c.ctx, n); x != nil {
		return 0, x
	}
	c.touch(n)
	return n, e
}
func (c *boundedConn) Write(p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		n := len(p)
		if n > MaxChunk {
			n = MaxChunk
		}
		if e := c.writePace.wait(c.ctx, n); e != nil {
			return total, e
		}
		if e := c.Conn.SetWriteDeadline(time.Now().Add(15 * time.Second)); e != nil {
			return total, e
		}
		w, e := c.Conn.Write(p[:n])
		total += w
		p = p[w:]
		c.touch(w)
		if e != nil {
			return total, e
		}
		if w == 0 {
			return total, io.ErrShortWrite
		}
	}
	return total, nil
}

// Copy owns both streams and joins both directions on EOF, failure or cancel.
func Copy(ctx context.Context, a, b net.Conn) error {
	stop := context.AfterFunc(ctx, func() { a.Close(); b.Close() })
	defer stop()
	done := make(chan error, 2)
	go func() { _, e := io.CopyBuffer(a, b, make([]byte, MaxChunk)); done <- e }()
	go func() { _, e := io.CopyBuffer(b, a, make([]byte, MaxChunk)); done <- e }()
	e := <-done
	a.Close()
	b.Close()
	<-done
	return e
}
