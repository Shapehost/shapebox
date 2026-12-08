//go:build integration

package httpapi

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/shapehost/shapebox/internal/desktoprelay"
	"github.com/shapehost/shapebox/internal/filestreamrelay"
	"github.com/shapehost/shapebox/internal/noderelay"
)

// A node's project-share refusal of a desktop or file-stream open reaches the
// browser as the typed capacity close; any other node refusal stays
// node_unavailable. The node learns that it may type the refusal from the
// control plane's real control-route upgrade, and only from that route.
func TestNodeProjectShareRefusalClosesTypedCapacity(t *testing.T) {
	c := newCloseFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	// The node routes, served as for a verified mTLS client holding the
	// fixture's active node certificate, on the fixture's brokers.
	nodes := &Handler{secure: true, machines: c.store,
		desktopBroker: c.handler.desktopBroker, desktopContext: ctx, desktopControlSlots: make(chan struct{}, 4), desktopDataSlots: make(chan struct{}, 4),
		fileStreamBroker: c.handler.fileStreamBroker, fileStreamContext: ctx, fileStreamControlSlots: make(chan struct{}, 4), fileStreamDataSlots: make(chan struct{}, 4)}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{c.cert}, VerifiedChains: [][]*x509.Certificate{{c.cert}}}
		if !nodes.desktopSocket(w, r) && !nodes.fileStreamSocket(w, r) {
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	dial := func(t *testing.T, route, protocol string) (*websocket.Conn, string) {
		t.Helper()
		conn, resp, e := websocket.Dial(ctx, "ws"+strings.TrimPrefix(server.URL, "http")+route, &websocket.DialOptions{Subprotocols: []string{protocol}})
		if e != nil {
			t.Fatal(route, e)
		}
		t.Cleanup(func() { conn.CloseNow() })
		return conn, resp.Header.Get(noderelay.RefusalsHeader)
	}
	live := func(t *testing.T, ok func() bool) {
		t.Helper()
		for end := time.Now().Add(5 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatal("node connection not registered")
			}
		}
	}
	modes := []struct {
		refusal string
		want    streamClose
	}{{noderelay.RefusalCapacity, closeCapacity}, {"", closeNodeUnavailable}}

	t.Run("desktop", func(t *testing.T) {
		if _, header := dial(t, "/v1/nodes/desktop-data", desktoprelay.DataProtocol); header != "" {
			t.Fatal("data route announced typed refusals", header)
		}
		node, header := dial(t, "/v1/nodes/desktop-relay", desktoprelay.ControlProtocol)
		if header != noderelay.RefusalCapacity {
			t.Fatalf("control route announced %q", header)
		}
		live(t, func() bool { ok, _ := c.handler.desktopBroker.Live("node-a"); return ok })
		refusal := make(chan string, 1)
		go func() {
			for {
				var q desktoprelay.Request
				if desktoprelay.ReadJSON(ctx, node, &q) != nil {
					return
				}
				_, hash, _ := q.Binding()
				r := desktoprelay.Response{ID: q.ID, RequestSHA256: hash, OK: q.Close != ""}
				if q.Open != nil {
					r.Refusal = <-refusal
				}
				if desktoprelay.WriteJSON(ctx, node, r) != nil {
					return
				}
			}
		}()
		for i, m := range modes {
			id, ticket := c.readyDesktop(t, c.owner, "node-refusal-"+string(rune('a'+i)))
			refusal <- m.refusal
			wantClose(t, c.streamClosed(t, c.desktopAttach(id), desktoprelay.BrowserProtocol, c.token, ticketMessage(ticket)), m.want)
		}
	})
	t.Run("file_stream", func(t *testing.T) {
		node, header := dial(t, "/v1/nodes/file-stream-relay", filestreamrelay.ControlProtocol)
		if header != noderelay.RefusalCapacity {
			t.Fatalf("control route announced %q", header)
		}
		live(t, func() bool { ok, _ := c.handler.fileStreamBroker.Live("node-a"); return ok })
		refusal := make(chan string, 1)
		go func() {
			for {
				var q filestreamrelay.Request
				if filestreamrelay.ReadJSON(ctx, node, &q) != nil {
					return
				}
				_, hash, _ := q.Binding()
				r := filestreamrelay.Response{ID: q.ID, RequestSHA256: hash, OK: q.Close != ""}
				if q.Open != nil {
					r.Refusal = <-refusal
				}
				if filestreamrelay.WriteJSON(ctx, node, r) != nil {
					return
				}
			}
		}()
		for i, m := range modes {
			t.Run(m.want.Reason, func(t *testing.T) {
				id, ticket := c.readyTransfer(t, c.owner, "node-refusal-"+string(rune('a'+i)))
				refusal <- m.refusal
				wantClose(t, c.streamClosed(t, c.transferStream(id), filestreamrelay.BrowserProtocol, c.token, ticketMessage(ticket)), m.want)
			})
		}
	})
}
