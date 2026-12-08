//go:build integration

package httpapi

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/desktoprelay"
	"github.com/shapehost/shapebox/internal/guestdesktop"
	"github.com/shapehost/shapebox/internal/noderelay"
	"github.com/coder/websocket"
)

// A desktop request the node's live relay does not answer within the broker's
// per-call bound (8 s) fails only that request, with the typed retryable
// answer: the ticket request gets 503 node_relay_timeout with Retry-After, an
// attach is closed 4504 node_timeout. The node's relay connection stays up:
// the late answers are dropped, the retried ticket request and a later attach
// are answered over the same connection.
func TestNodeAnswerTimeoutFailsOnlyTheCall(t *testing.T) {
	c := newCloseFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	nodes := &Handler{secure: true, machines: c.store,
		desktopBroker: c.handler.desktopBroker, desktopContext: ctx, desktopControlSlots: make(chan struct{}, 4), desktopDataSlots: make(chan struct{}, 4)}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{c.cert}, VerifiedChains: [][]*x509.Certificate{{c.cert}}}
		if !nodes.desktopSocket(w, r) {
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	node, _, e := websocket.Dial(ctx, "ws"+strings.TrimPrefix(server.URL, "http")+"/v1/nodes/desktop-relay", &websocket.DialOptions{Subprotocols: []string{desktoprelay.ControlProtocol}})
	if e != nil {
		t.Fatal(e)
	}
	defer node.CloseNow()
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if ok, _ := c.handler.desktopBroker.Live("node-a"); ok {
			break
		}
		if time.Now().After(end) {
			t.Fatal("node connection not registered")
		}
	}
	requests := make(chan desktoprelay.Request, 8)
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		for {
			var q desktoprelay.Request
			if desktoprelay.ReadJSON(ctx, node, &q) != nil {
				return
			}
			requests <- q
		}
	}()
	next := func(t *testing.T) desktoprelay.Request {
		t.Helper()
		select {
		case q := <-requests:
			return q
		case <-ended:
			t.Fatal("node connection ended")
		case <-ctx.Done():
			t.Fatal("no request")
		}
		return desktoprelay.Request{}
	}
	reply := func(t *testing.T, q desktoprelay.Request, r desktoprelay.Response) {
		t.Helper()
		_, hash, _ := q.Binding()
		r.ID, r.RequestSHA256 = q.ID, hash
		if q.Discovery != nil {
			h, _ := q.Discovery.SHA256()
			r.OK = true
			r.Discovery = &guestdesktop.DiscoveryResult{Version: 1, Discovery: *q.Discovery, RequestSHA256: h, Epochs: guestdesktop.Epochs{GuestBootID: "01234567-89ab-cdef-0123-456789abcdef", AgentEpoch: strings.Repeat("a", 32), DesktopEpoch: strings.Repeat("b", 32)}}
		}
		if e := desktoprelay.WriteJSON(ctx, node, r); e != nil {
			t.Fatal(e)
		}
	}
	stillLive := func(t *testing.T) {
		t.Helper()
		select {
		case <-ended:
			t.Fatal("the node's relay connection ended")
		default:
		}
		if ok, _ := c.handler.desktopBroker.Live("node-a"); !ok {
			t.Fatal("the node's relay connection is no longer current")
		}
	}

	r, _, e := c.store.CreateDesktop(c.ctx, c.owner, c.project, c.machine, "node-timeout", "control")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { c.store.RevokeDesktop(c.ctx, c.owner, c.project, c.machine, r.ID) })
	tickets := "/v1/projects/" + c.project + "/machines/" + c.machine + "/desktops/" + r.ID + "/tickets"

	// The ticket request's discovery is held on a live node past 8 s.
	answered := make(chan relayAnswer, 1)
	go func() { answered <- relayPOST(c.eventFixture, tickets, `{}`) }()
	held := next(t)
	if held.Discovery == nil {
		t.Fatal("first request is not the discovery")
	}
	got := <-answered
	if got.status != 503 || got.code != noderelay.TimeoutCode || got.retryAfter != noderelay.TimeoutRetryAfterSeconds {
		t.Fatalf("ticket on a busy node: %d %q Retry-After %q", got.status, got.code, got.retryAfter)
	}
	if got.elapsed < 7*time.Second {
		t.Fatal("answered before the call bound", got.elapsed)
	}
	stillLive(t)
	// The late answer is validated and dropped; the retry is served on the
	// same connection.
	reply(t, held, desktoprelay.Response{})
	go func() { answered <- relayPOST(c.eventFixture, tickets, `{}`) }()
	retry := next(t)
	if retry.Discovery == nil || retry.Sequence != held.Sequence+1 {
		t.Fatal("retried discovery", retry.Sequence, held.Sequence)
	}
	reply(t, retry, desktoprelay.Response{})
	if got = <-answered; got.status != 201 {
		t.Fatalf("retried ticket: %d %s", got.status, got.body)
	}
	var ticket struct {
		Ticket string `json:"ticket"`
	}
	if e = json.Unmarshal(got.body, &ticket); e != nil || ticket.Ticket == "" {
		t.Fatal("ticket", e, string(got.body))
	}

	// The attach's open is held past 8 s: only that stream ends, typed.
	start := time.Now()
	wantClose(t, c.streamClosed(t, c.desktopAttach(r.ID), desktoprelay.BrowserProtocol, c.token, ticketMessage(ticket.Ticket)), closeNodeTimeout)
	if elapsed := time.Since(start); elapsed < 7*time.Second {
		t.Fatal("attach closed before the call bound", elapsed)
	}
	open := next(t)
	if open.Open == nil {
		t.Fatal("attach did not open")
	}
	stillLive(t)
	reply(t, open, desktoprelay.Response{})

	// A later attach is still carried by the same connection: the node's
	// capacity refusal reaches the browser.
	id, other := c.readyDesktop(t, c.owner, "node-timeout-next")
	refused := make(chan desktoprelay.Request, 1)
	go func() {
		select {
		case q := <-requests:
			_, hash, _ := q.Binding()
			desktoprelay.WriteJSON(ctx, node, desktoprelay.Response{ID: q.ID, RequestSHA256: hash, Refusal: noderelay.RefusalCapacity})
			refused <- q
		case <-ctx.Done():
		}
	}()
	wantClose(t, c.streamClosed(t, c.desktopAttach(id), desktoprelay.BrowserProtocol, c.token, ticketMessage(other)), closeCapacity)
	if q := <-refused; q.Open == nil || q.Sequence != open.Sequence+1 {
		t.Fatal("later attach", q.Sequence, open.Sequence)
	}
	stillLive(t)
}
