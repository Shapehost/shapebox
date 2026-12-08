package guestpreviewbridge

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/guestpreview"
	"io"
	"net"
	"reflect"
	"sync"
	"time"
)

type WireRequest struct {
	Version   int                     `json:"version"`
	Discovery *guestpreview.Discovery `json:"discovery,omitempty"`
	Request   *guestpreview.Request   `json:"request,omitempty"`
}
type WireResponse struct {
	Version       int                           `json:"version"`
	RequestSHA256 string                        `json:"request_sha256"`
	Accepted      bool                          `json:"accepted"`
	Discovery     *guestpreview.DiscoveryResult `json:"discovery,omitempty"`
}

func WriteFrame(w io.Writer, v any) error {
	b, e := json.Marshal(v)
	if e != nil || len(b) == 0 || len(b) > guestpreview.MaxEnvelopeBytes {
		return guestpreview.ErrInvalid
	}
	var h [4]byte
	binary.BigEndian.PutUint32(h[:], uint32(len(b)))
	for _, part := range [][]byte{h[:], b} {
		n, e := w.Write(part)
		if e != nil {
			return e
		}
		if n != len(part) {
			return io.ErrShortWrite
		}
	}
	return nil
}
func ReadFrame(r io.Reader, v any) error {
	var h [4]byte
	if _, e := io.ReadFull(r, h[:]); e != nil {
		return e
	}
	n := binary.BigEndian.Uint32(h[:])
	if n == 0 || n > guestpreview.MaxEnvelopeBytes {
		return guestpreview.ErrInvalid
	}
	b := make([]byte, n)
	if _, e := io.ReadFull(r, b); e != nil {
		return e
	}
	target := reflect.ValueOf(v)
	if target.Kind() != reflect.Pointer || target.IsNil() {
		return guestpreview.ErrInvalid
	}
	fresh := reflect.New(target.Elem().Type())
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(fresh.Interface()) != nil || d.Decode(&struct{}{}) != io.EOF {
		return guestpreview.ErrInvalid
	}
	target.Elem().Set(fresh.Elem())
	return nil
}

// Serve requires the fixed host-CID-only vsock listener supplied by the guest
// entrypoint. Eight bounded control handlers cannot consume unlimited goroutines.
func (b *Bridge) Serve(ctx context.Context, l net.Listener) error {
	stop := context.AfterFunc(ctx, func() { l.Close() })
	defer stop()
	defer l.Close()
	slots := make(chan struct{}, 8)
	var wg sync.WaitGroup
	defer func() {
		closeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		b.Close(closeCtx)
		wg.Wait()
	}()
	for {
		c, e := l.Accept()
		if e != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return e
		}
		select {
		case slots <- struct{}{}:
			wg.Add(1)
			go func() { defer wg.Done(); defer func() { <-slots }(); defer c.Close(); b.serveConn(ctx, c) }()
		default:
			c.Close()
		}
	}
}
func (b *Bridge) serveConn(ctx context.Context, c net.Conn) {
	c.SetDeadline(time.Now().Add(5 * time.Second))
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	var q WireRequest
	if ReadFrame(c, &q) != nil || q.Version != 1 || (q.Discovery == nil) == (q.Request == nil) {
		return
	}
	if q.Discovery != nil {
		r, e := b.Discover(ctx, *q.Discovery)
		if e != nil {
			return
		}
		WriteFrame(c, WireResponse{Version: 1, RequestSHA256: r.RequestSHA256, Accepted: true, Discovery: &r})
		return
	}
	r := q.Request
	hash, e := r.SHA256()
	if e != nil {
		return
	}
	switch r.Action {
	case "open":
		b.open(ctx, guestpreview.Open{Version: r.Version, Identity: r.Identity, ExpiresAt: r.ExpiresAt}, c, func() error { return WriteFrame(c, WireResponse{Version: 1, RequestSHA256: hash, Accepted: true}) })
	case "renew":
		if b.Renew(ctx, guestpreview.Renew{Version: r.Version, Identity: r.Identity, ExpiresAt: r.ExpiresAt}) == nil {
			WriteFrame(c, WireResponse{Version: 1, RequestSHA256: hash, Accepted: true})
		}
	}
}
