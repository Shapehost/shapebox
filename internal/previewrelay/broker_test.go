package previewrelay

import (
	"context"
	"crypto/x509"
	"github.com/shapehost/shapebox/internal/guestpreview"
	"github.com/coder/websocket"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func testDiscovery() guestpreview.Discovery {
	return guestpreview.Discovery{Version: 1, Runtime: guestpreview.Runtime{ProjectID: strings.Repeat("a", 32), MachineID: strings.Repeat("b", 32), AssignmentID: strings.Repeat("c", 32), StartOperationID: strings.Repeat("d", 32), StartCommandSHA256: strings.Repeat("a", 64), NodeID: "node-a", NodeGenerationSHA256: strings.Repeat("b", 64), MachineGeneration: 1, AssignmentEpoch: 1}, Target: guestpreview.Target{Port: 8080, Protocol: guestpreview.ProtocolHTTP}, RouteID: strings.Repeat("e", 32), ChallengeID: strings.Repeat("f", 32)}
}
func TestBrokerDedicatedDiscoveryAndPeerDisconnect(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	b := New(ctx)
	ready := make(chan struct{})
	leaf := &x509.Certificate{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, e := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{ControlProtocol}})
		if e != nil {
			return
		}
		close(ready)
		b.ServeNode(r.Context(), "node-a", leaf, c, func(context.Context) error { return nil })
	}))
	defer srv.Close()
	node, _, e := websocket.Dial(ctx, "ws"+strings.TrimPrefix(srv.URL, "http"), &websocket.DialOptions{Subprotocols: []string{ControlProtocol}})
	if e != nil {
		t.Fatal(e)
	}
	defer node.CloseNow()
	<-ready
	// The reader loop registers the peer before the first call; synchronize that
	// state explicitly rather than assuming a scheduling delay is sufficient.
	deadline := time.Now().Add(time.Second)
	for {
		b.mu.Lock()
		present := b.peers["node-a"] != nil
		b.mu.Unlock()
		if present {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("peer not registered")
		}
		time.Sleep(time.Millisecond)
	}
	d := testDiscovery()
	received := make(chan error, 1)
	go func() {
		var q Request
		e := ReadJSON(ctx, node, &q)
		if e != nil {
			received <- e
			return
		}
		hash, _ := d.SHA256()
		result := guestpreview.DiscoveryResult{Version: 1, Discovery: d, RequestSHA256: hash, Epochs: guestpreview.Epochs{GuestBootID: "11111111-1111-1111-1111-111111111111", AgentEpoch: strings.Repeat("a", 32)}}
		received <- WriteJSON(ctx, node, Response{ID: q.ID, OK: true, RequestSHA256: hash, Discovery: &result})
	}()
	response, identity, e := b.Call(ctx, "node-a", Request{Discovery: &d})
	if e != nil || identity != leaf || response.Discovery == nil || !response.Discovery.ValidFor(d) {
		t.Fatal("unbound discovery", e)
	}
	if e = <-received; e != nil {
		t.Fatal(e)
	}
	call, stop := context.WithCancel(ctx)
	stop()
	if _, _, e = b.Call(call, "node-a", Request{Discovery: &d}); e == nil {
		t.Fatal("canceled call dispatched")
	}
	cancel()
}
func TestDataNonceExactScopeOneUseAndCleanup(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	b := New(ctx)
	nonce, d, cleanup, e := testPrepare(t, b, ctx, "node-a", strings.Repeat("a", 32), strings.Repeat("b", 64))
	if e != nil {
		t.Fatal(e)
	}
	defer cleanup()
	hello := DataHello{nonce, d.Attachment, d.SHA}
	for _, v := range []struct {
		node  string
		hello DataHello
	}{{"node-b", hello}, {"node-a", DataHello{nonce, strings.Repeat("c", 32), d.SHA}}, {"node-a", DataHello{nonce, d.Attachment, strings.Repeat("c", 64)}}} {
		if _, e = b.Consume(v.node, v.hello); e == nil {
			t.Fatal("cross-scope data accepted")
		}
	}
	if got, e := b.Consume("node-a", hello); e != nil || got != d {
		t.Fatal(e)
	}
	if _, e = b.Consume("node-a", hello); e == nil {
		t.Fatal("nonce replay accepted")
	}
	a, peer := net.Pipe()
	defer peer.Close()
	if err := d.Deliver(a); err != nil {
		t.Fatal(err)
	}
	cleanup()
	peer.SetReadDeadline(time.Now().Add(time.Second))
	if _, e = peer.Read(make([]byte, 1)); e == nil {
		t.Fatal("pending stream leaked")
	}
}
func TestCopyCancellationJoinsBlockedDirections(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	a, ap := net.Pipe()
	b, bp := net.Pipe()
	defer ap.Close()
	defer bp.Close()
	done := make(chan error, 1)
	go func() { done <- Copy(ctx, a, b) }()
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("copy leaked on cancellation")
	}
}
func TestStreamPacingBurstRateAndCancellation(t *testing.T) {
	var p pace
	ctx := context.Background()
	start := time.Now()
	for i := 0; i < 10; i++ {
		if e := p.wait(ctx, 32<<10); e != nil {
			t.Fatal(e)
		}
	}
	// 320 KiB minus64 KiB burst requires at least125ms at2 MiB/s.
	if elapsed := time.Since(start); elapsed < 110*time.Millisecond || elapsed > time.Second {
		t.Fatal("pacing outside bound", elapsed)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if e := p.wait(canceled, 32<<10); e == nil {
		t.Fatal("pacing ignored cancellation")
	}
}

func TestBinaryStreamRejectsTextAndOversizedMessages(t *testing.T) {
	for _, kind := range []websocket.MessageType{websocket.MessageText, websocket.MessageBinary} {
		t.Run(map[websocket.MessageType]string{websocket.MessageText: "text", websocket.MessageBinary: "oversized"}[kind], func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			done := make(chan error, 1)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				c, e := websocket.Accept(w, r, nil)
				if e != nil {
					done <- e
					return
				}
				stream := Stream(ctx, c)
				defer stream.Close()
				_, e = io.Copy(io.Discard, stream)
				done <- e
			}))
			defer server.Close()
			c, _, e := websocket.Dial(ctx, "ws"+strings.TrimPrefix(server.URL, "http"), nil)
			if e != nil {
				t.Fatal(e)
			}
			defer c.CloseNow()
			payload := make([]byte, 65<<10)
			if kind == websocket.MessageText {
				payload = []byte("not binary")
			}
			c.Write(ctx, kind, payload)
			// Read the close frame so the standard WebSocket close handshake
			// can finish; no application bytes are accepted for text frames.
			peerClosed := make(chan error, 1)
			go func() { _, _, err := c.Read(ctx); peerClosed <- err }()
			select {
			case e := <-done:
				if e == nil {
					t.Fatal("invalid websocket stream accepted")
				}
			case <-ctx.Done():
				t.Fatal("stream limit not enforced")
			}
			select {
			case err := <-peerClosed:
				want := websocket.StatusMessageTooBig
				if kind == websocket.MessageText {
					want = websocket.StatusUnsupportedData
				}
				if websocket.CloseStatus(err) != want {
					t.Fatal("wrong protocol rejection", err)
				}
			case <-ctx.Done():
				t.Fatal("close reader did not join")
			}

		})
	}
}

func TestRequestCanonicalPurposeAndExactAck(t *testing.T) {
	d := testDiscovery()
	q := Request{ID: strings.Repeat("1", 32), Sequence: 1, Discovery: &d}
	if _, _, e := q.Binding(); e != nil {
		t.Fatal(e)
	}
	for _, bad := range []Request{{ID: strings.Repeat("z", 32), Sequence: 1, Discovery: &d}, {ID: q.ID, Sequence: 0, Discovery: &d}, {ID: q.ID, Sequence: 1, Discovery: &d, Close: strings.Repeat("2", 32)}, {ID: q.ID, Sequence: 1, Close: strings.Repeat("z", 32)}, {ID: q.ID, Sequence: 1, Discovery: &d, Nonce: strings.Repeat("1", 64)}} {
		if _, _, e := bad.Binding(); e == nil {
			t.Fatal("malformed binding accepted")
		}
	}
	h := DataHello{strings.Repeat("a", 64), strings.Repeat("b", 32), strings.Repeat("c", 64)}
	ack := DataAck{true, h.Nonce, h.AttachmentID, h.RequestSHA256}
	if !ack.ValidFor(h) {
		t.Fatal("exact ack refused")
	}
	for _, bad := range []DataAck{{true, strings.Repeat("d", 64), h.AttachmentID, h.RequestSHA256}, {true, h.Nonce, strings.Repeat("d", 32), h.RequestSHA256}, {true, h.Nonce, h.AttachmentID, strings.Repeat("d", 64)}, {false, h.Nonce, h.AttachmentID, h.RequestSHA256}} {
		if bad.ValidFor(h) {
			t.Fatal("foreign ack accepted")
		}
	}
}
func TestLatePairDeliveryAfterCleanupIsClosed(t *testing.T) {
	b := New(context.Background())
	_, d, cleanup, e := testPrepare(t, b, context.Background(), "node-a", strings.Repeat("a", 32), strings.Repeat("b", 64))
	if e != nil {
		t.Fatal(e)
	}
	cleanup()
	a, z := net.Pipe()
	defer z.Close()
	if e = d.Deliver(a); e == nil {
		t.Fatal("late connection admitted")
	}
	if _, e = z.Write([]byte{1}); e == nil {
		t.Fatal("late connection leaked")
	}
}

// testPrepare reserves a pairing for an anonymous owner and prepares it.
func testPrepare(t *testing.T, b *Broker, ctx context.Context, node, attachment, hash string) (string, *Data, func(), error) {
	t.Helper()
	p, scope, ok := b.Reserve(node, "user", "project")
	if !ok {
		t.Fatal("reserve refused", scope)
	}
	return p.Prepare(ctx, node, attachment, hash)
}
