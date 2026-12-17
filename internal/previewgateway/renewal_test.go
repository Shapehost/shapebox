package previewgateway

import (
	"context"
	"net"
	"net/http"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/coder/websocket"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/previewrelay"
)

// Keep the WebSocket handshake and both ends of the relay inside synctest.
// A real TCP socket would prevent the test clock from advancing.
type controlPipe struct {
	net.Conn
	once sync.Once
}

func (p *controlPipe) Addr() net.Addr { return p.LocalAddr() }
func (p *controlPipe) Close() error   { return nil } // the HTTP handler owns the connection
func (p *controlPipe) Accept() (net.Conn, error) {
	var c net.Conn
	p.once.Do(func() { c = p.Conn })
	if c == nil {
		return nil, net.ErrClosed
	}
	return c, nil
}

type renewalAuthority struct {
	*renewedStore
	until time.Time
}

func (s *renewalAuthority) RenewPreviewAttachment(context.Context, string, string, string) (machines.PreviewAttachment, error) {
	a := s.a
	a.ExpiresAt = s.until
	return a, nil
}

func TestAttachmentRenewalAcknowledgement(t *testing.T) {
	for _, tc := range []struct {
		name string
		late bool
	}{{"timely", false}, {"late", true}} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				testRenewalAcknowledgement(t, tc.late)
			})
		})
	}
}

func testRenewalAcknowledgement(t *testing.T, late bool) {
	ctx, stop := context.WithTimeout(t.Context(), 30*time.Second)
	defer stop()
	g, f, host, broker := handoffGateway(t, ctx)
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	go http.Serve(&controlPipe{Conn: server}, handoffControl(ctx, broker))
	transport := &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
		return client, nil
	}}
	ws, _, err := websocket.Dial(ctx, "ws://control.test", &websocket.DialOptions{
		HTTPClient:   &http.Client{Transport: transport},
		Subprotocols: []string{previewrelay.ControlProtocol},
	})
	if err != nil {
		t.Fatal(err)
	}

	// The production renewal tick is at 10s. Answer at 11s or 13s,
	// straddling the old expiry but within the broker's call timeout.
	old := time.Now().UTC().Add(12 * time.Second)
	next := old.Add(4 * time.Second)
	ack := old.Add(-time.Second)
	if late {
		ack = old.Add(time.Second)
	}
	node := runHandoffNode(t, ctx, broker, ws, ack)
	f.a.ExpiresAt = old
	// Idle checks report a longer lease so only the acknowledged expiry
	// can cancel the request, even if the store has advanced further.
	g.store = &renewalAuthority{&renewedStore{fakeAuthority: f}, next}
	req, cancel := context.WithCancel(ctx)
	defer cancel()
	conn, finish, err := g.attach(req, cancel, admission{}, "secret-cookie", host)
	if err != nil {
		t.Fatal(err)
	}
	var once sync.Once
	defer once.Do(finish)
	advance := func(at time.Time) {
		time.Sleep(time.Until(at))
		synctest.Wait()
	}
	advance(old.Add(-time.Nanosecond))
	if req.Err() != nil {
		t.Fatal("request ended before the original expiry")
	}
	advance(old)
	if (req.Err() != nil) != late {
		t.Fatalf("unexpected request state at original expiry: %v", req.Err())
	}
	if late {
		advance(ack)
	}
	select {
	case renew := <-node.renewed:
		if renew.Identity != f.a.Identity || !renew.ExpiresAt.Equal(next) {
			t.Fatal("node acknowledged a different renewal")
		}
	default:
		t.Fatal("node did not acknowledge the renewal")
	}
	if !late {
		advance(next.Add(-time.Nanosecond))
		if n, err := conn.Write([]byte{1}); n != 1 || err != nil {
			t.Fatalf("traffic stopped during renewed lease: n=%d err=%v", n, err)
		}
		advance(next)
	}
	if ctx.Err() != nil || req.Err() != context.Canceled {
		t.Fatalf("expected lease cancellation, got request=%v parent=%v", req.Err(), ctx.Err())
	}
	if n, err := conn.Write([]byte{2}); n != 0 || err == nil {
		t.Fatalf("traffic after expiry: n=%d err=%v", n, err)
	}
	once.Do(finish)
	assertNothingHeld(t, g, f, broker)
}
