package previeworigin

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// Observe the raw TLS pipe after the handshake, and the guest pipe from
// admission. Neither peer drains a blocked write on behalf of the server.
type duplexProbe struct {
	net.Conn
	armed       atomic.Bool
	attachment  context.Context
	earlyClose  atomic.Bool
	active      atomic.Int32
	read, write chan struct{}
}

func (p *duplexProbe) Close() error {
	if p.attachment != nil && p.attachment.Err() == nil {
		p.earlyClose.Store(true)
	}
	return p.Conn.Close()
}

func (p *duplexProbe) arm() {
	p.read, p.write = make(chan struct{}, 1), make(chan struct{}, 1)
	p.armed.Store(true)
}

func (p *duplexProbe) enter(signal chan struct{}) {
	p.active.Add(1)
	select {
	case signal <- struct{}{}:
	default:
	}
}

func (p *duplexProbe) Read(b []byte) (int, error) {
	if p.armed.Load() {
		p.enter(p.read)
		defer p.active.Add(-1)
	}
	return p.Conn.Read(b)
}

func (p *duplexProbe) Write(b []byte) (int, error) {
	if p.armed.Load() {
		p.enter(p.write)
		defer p.active.Add(-1)
	}
	return p.Conn.Write(b)
}

func testCustomerDuplex(t *testing.T, now time.Time, project string, open func(func(net.Conn) net.Conn) (*customerConnection, *tls.Conn, string)) {
	t.Helper()
	for _, mode := range []string{"attachment", "generation", "expired", "blocked_guest", "blocked_tls", "idle_withdrawal"} {
		raw := &duplexProbe{}
		c, client, host := open(func(conn net.Conn) net.Conn {
			raw.Conn = conn
			return raw
		})
		raw.arm()
		t.Run("duplex_"+mode, func(t *testing.T) {
			parent, stop := context.WithCancel(t.Context())
			defer stop()
			attachment, cancel := context.WithCancel(t.Context())
			defer cancel()
			a, peer := net.Pipe()
			defer a.Close()
			defer peer.Close()
			if err := peer.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
				t.Fatal(err)
			}
			raw.attachment = attachment
			guest := &duplexProbe{Conn: a, attachment: attachment}
			guest.arm()

			route := customerRoute{project, project, "app", host, 11, now.Add(time.Hour)}
			var withdrawn atomic.Bool
			switch mode {
			case "generation":
				route.generation++
			case "expired":
				route.expires = now
			case "attachment":
				withdrawn.Store(true)
			}
			authorized := func(ctx context.Context) bool { return ctx.Err() == nil && !withdrawn.Load() }
			done := make(chan struct{})
			go func() {
				defer close(done)
				c.serveDedicated(parent, route, authorized, cancel, guest)
			}()
			limit := time.After(2 * time.Second)
			wait := func(ch <-chan struct{}, what string) {
				t.Helper()
				select {
				case <-ch:
				case <-limit:
					t.Fatalf("timed out waiting for %s", what)
				}
			}
			switch mode {
			case "blocked_guest", "blocked_tls", "idle_withdrawal":
				wait(raw.read, "TLS reader")
				wait(guest.read, "guest reader")
				if mode == "idle_withdrawal" {
					withdrawn.Store(true)
				} else {
					src, pending := net.Conn(client), guest.write
					if mode == "blocked_tls" {
						src, pending = peer, raw.write
					}
					if n, err := src.Write([]byte{1}); n != 1 || err != nil {
						t.Fatalf("marker write: %d bytes, %v", n, err)
					}
					wait(pending, "blocked writer")
					stop()
				}
				wait(done, "both pumps to join")
			default:
				wait(done, "admission refusal")
				if len(raw.read)+len(raw.write)+len(guest.read)+len(guest.write) != 0 {
					t.Fatal("payload I/O before admission")
				}
			}
			if raw.earlyClose.Load() || guest.earlyClose.Load() {
				t.Fatal("transport closed before attachment cancellation")
			}
			if raw.active.Load() != 0 || guest.active.Load() != 0 || attachment.Err() == nil {
				t.Fatal("dedicated connection returned with live I/O or attachment")
			}
			for _, conn := range []net.Conn{client, peer} {
				if n, err := conn.Read(make([]byte, 1)); n != 0 || !errors.Is(err, io.EOF) {
					t.Fatalf("after shutdown: read %d bytes, error %v", n, err)
				}
			}
		})
	}
}
