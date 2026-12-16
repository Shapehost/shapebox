package previewgateway

import (
	"context"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/shapehost/shapebox/internal/guestpreview"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/previewrelay"
)

// BRW-10: once the gateway receives a data connection from Data.Ready it owns
// it; the broker can no longer close it. These tests drive Gateway.attach over
// a real broker and a fake node, then check that the gateway's own cleanup
// closes and joins the handed-off connection before the node is told to Close,
// and that no pairing, slot or attachment is left behind.

type handoffNode struct {
	peer       net.Conn                // node end of the delivered data connection
	peerClosed chan struct{}           // closed when the gateway end was closed
	closeSeen  chan bool               // per Close request: was the data connection already closed?
	renewed    chan guestpreview.Renew // reported after the matching response is written
	done       chan struct{}
}

func handoffControl(ctx context.Context, broker *previewrelay.Broker) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, e := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{previewrelay.ControlProtocol}})
		if e != nil {
			return
		}
		broker.ServeNode(ctx, "node-a", &x509.Certificate{}, c, func(context.Context) error { return nil })
	})
}

func startHandoffNode(t *testing.T, ctx context.Context, broker *previewrelay.Broker) *handoffNode {
	t.Helper()
	control := httptest.NewServer(handoffControl(ctx, broker))
	t.Cleanup(control.Close)
	ws, _, e := websocket.Dial(ctx, control.URL, &websocket.DialOptions{Subprotocols: []string{previewrelay.ControlProtocol}})
	if e != nil {
		t.Fatal(e)
	}
	return runHandoffNode(t, ctx, broker, ws, time.Time{})
}

func runHandoffNode(t *testing.T, ctx context.Context, broker *previewrelay.Broker, ws *websocket.Conn, acknowledgeAfter time.Time) *handoffNode {
	t.Helper()
	n := &handoffNode{peerClosed: make(chan struct{}), closeSeen: make(chan bool, 4), renewed: make(chan guestpreview.Renew, 1), done: make(chan struct{})}
	gatewayEnd, peer := net.Pipe()
	n.peer = peer
	go func() {
		// The gateway writes nothing in these tests; any read result means the
		// pipe is closed from the gateway side.
		var b [1]byte
		peer.Read(b[:])
		close(n.peerClosed)
	}()
	go func() {
		defer close(n.done)
		for {
			var q previewrelay.Request
			if previewrelay.ReadJSON(ctx, ws, &q) != nil {
				return
			}
			_, hash, e := q.Binding()
			if e != nil {
				return
			}
			if q.Open != nil {
				d, e := broker.Consume("node-a", previewrelay.DataHello{Nonce: q.Nonce, AttachmentID: q.Open.Identity.AttachmentID, RequestSHA256: hash})
				if e != nil || d.Deliver(gatewayEnd) != nil {
					return
				}
			}
			if q.Close != "" {
				select {
				case <-n.peerClosed:
					n.closeSeen <- true
				default:
					n.closeSeen <- false
				}
			}
			if q.Renew != nil {
				time.Sleep(time.Until(acknowledgeAfter))
			}
			if previewrelay.WriteJSON(ctx, ws, previewrelay.Response{ID: q.ID, RequestSHA256: hash, OK: true}) != nil {
				return
			}
			if q.Renew != nil {
				select {
				case n.renewed <- *q.Renew:
				case <-ctx.Done():
					return
				}
			}
		}
	}()
	if e := ws.Ping(ctx); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { ws.CloseNow(); peer.Close(); <-n.done })
	return n
}

func handoffGateway(t *testing.T, ctx context.Context) (*Gateway, *fakeAuthority, string, *previewrelay.Broker) {
	t.Helper()
	g, f, host := testGateway(t)
	broker := previewrelay.New(ctx)
	g.ctx, g.broker = ctx, broker
	f.a = machines.PreviewAttachment{UserID: "user-a", Identity: guestpreview.Identity{Runtime: guestpreview.Runtime{ProjectID: strings.Repeat("a", 32), MachineID: strings.Repeat("b", 32), AssignmentID: strings.Repeat("c", 32), StartOperationID: strings.Repeat("d", 32), StartCommandSHA256: strings.Repeat("e", 64), NodeID: "node-a", NodeGenerationSHA256: strings.Repeat("f", 64), MachineGeneration: 1, AssignmentEpoch: 1}, Target: guestpreview.Target{Port: 8080, Protocol: guestpreview.ProtocolHTTP}, Epochs: guestpreview.Epochs{GuestBootID: "11111111-1111-1111-1111-111111111111", AgentEpoch: strings.Repeat("a", 32)}, RouteID: strings.Repeat("b", 32), AttachmentID: strings.Repeat("c", 32)}, ExpiresAt: time.Now().UTC().Add(30 * time.Second)}
	return g, f, host, broker
}

func waitClosed(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatal(what)
	}
}

func assertNothingHeld(t *testing.T, g *Gateway, f *fakeAuthority, broker *previewrelay.Broker) {
	t.Helper()
	if slots, users, projects := g.slots.InUse(); slots != 0 || users != 0 || projects != 0 {
		t.Fatal("stream slot held after cleanup", slots, users, projects)
	}
	if n := broker.Pending(); n != 0 {
		t.Fatal("pending pairing held after cleanup", n)
	}
	f.mu.Lock()
	released, discarded := f.released, f.discarded
	f.mu.Unlock()
	if released != 1 || discarded != 0 {
		t.Fatal("attachment not released exactly once", released, discarded)
	}
}

func TestHandedOffDataConnectionFinishClosesAndJoinsBeforeNodeClose(t *testing.T) {
	ctx, stop := context.WithTimeout(context.Background(), 15*time.Second)
	defer stop()
	g, f, host, broker := handoffGateway(t, ctx)
	node := startHandoffNode(t, ctx, broker)

	reqCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	conn, finish, e := g.attach(reqCtx, cancel, admission{}, "secret-cookie", host)
	if e != nil {
		t.Fatal(e)
	}
	if n := broker.Pending(); n != 0 {
		t.Fatal("consumed pairing still pending", n)
	}
	if slots, _, _ := g.slots.InUse(); slots != 1 {
		t.Fatal("handed-off stream holds no slot", slots)
	}
	// A gateway reader blocked in the handed-off connection, as ReverseProxy
	// would be while waiting for guest bytes.
	readErr := make(chan error, 1)
	go func() {
		var b [8]byte
		_, err := conn.Read(b[:])
		readErr <- err
	}()
	select {
	case <-node.peerClosed:
		t.Fatal("data connection closed before cleanup")
	case <-time.After(50 * time.Millisecond):
	}

	finish()

	// finish returned: boundedConn.Close joined the blocked reader, and the
	// node saw the close before it was asked to Close the attachment.
	select {
	case err := <-readErr:
		if err == nil {
			t.Fatal("blocked read returned data after cleanup")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("blocked reader still running after cleanup")
	}
	waitClosed(t, node.peerClosed, "gateway cleanup left the handed-off data connection open")
	select {
	case closedFirst := <-node.closeSeen:
		if !closedFirst {
			t.Fatal("node Close sent while the gateway still held the data connection")
		}
	default:
		t.Fatal("finish did not send the node Close")
	}
	if _, err := conn.Write([]byte("x")); err == nil {
		t.Fatal("write accepted after cleanup")
	}
	assertNothingHeld(t, g, f, broker)
}

func TestHandedOffDataConnectionClosesWhenRequestEnds(t *testing.T) {
	ctx, stop := context.WithTimeout(context.Background(), 15*time.Second)
	defer stop()
	g, f, host, broker := handoffGateway(t, ctx)
	node := startHandoffNode(t, ctx, broker)

	reqCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	conn, finish, e := g.attach(reqCtx, cancel, admission{}, "secret-cookie", host)
	if e != nil {
		t.Fatal(e)
	}
	var once sync.Once
	defer once.Do(finish)

	// The browser request ends (client gone, gateway shutdown or an authority
	// watcher cancelling): the owned connection closes without waiting for
	// finish, so no copy can keep running on it.
	cancel()
	waitClosed(t, node.peerClosed, "ended request left the handed-off data connection open")
	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Fatal("read succeeded on a closed handed-off connection")
	}

	once.Do(finish)
	select {
	case closedFirst := <-node.closeSeen:
		if !closedFirst {
			t.Fatal("node Close sent while the gateway still held the data connection")
		}
	default:
		t.Fatal("finish did not send the node Close")
	}
	assertNothingHeld(t, g, f, broker)
}
