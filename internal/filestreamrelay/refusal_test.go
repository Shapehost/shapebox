package filestreamrelay

import (
	"context"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	fs "github.com/shapehost/shapebox/internal/guestfilestream"
	"github.com/shapehost/shapebox/internal/noderelay"
	"github.com/coder/websocket"
)

// A node may type only a refused open, and only as project capacity: Call
// then returns ErrCapacity (which is still ErrUnavailable). Any other use of
// the field ends the connection.
func TestOpenRefusalTypedOnlyForRefusedOpens(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	b := New(ctx)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, e := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{ControlProtocol}})
		if e == nil {
			b.ServeNode(r.Context(), "node-a", &x509.Certificate{}, c, func(context.Context) error { return nil })
		}
	}))
	defer srv.Close()
	dial := func() *websocket.Conn {
		t.Helper()
		b.mu.Lock()
		previous := b.peers["node-a"]
		b.mu.Unlock()
		c, _, e := websocket.Dial(ctx, "ws"+strings.TrimPrefix(srv.URL, "http"), &websocket.DialOptions{Subprotocols: []string{ControlProtocol}})
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { c.CloseNow() })
		for end := time.Now().Add(2 * time.Second); ; time.Sleep(time.Millisecond) {
			b.mu.Lock()
			p := b.peers["node-a"]
			b.mu.Unlock()
			if p != nil && p != previous {
				return c
			}
			if time.Now().After(end) {
				t.Fatal("peer not registered")
			}
		}
	}
	now := time.Now().UTC()
	hash := strings.Repeat("b", 64)
	command := fs.Command{Version: 2, Runtime: fs.Runtime{ProjectID: strings.Repeat("a", 32), MachineID: strings.Repeat("2", 32), AssignmentID: strings.Repeat("3", 32), StartOperationID: strings.Repeat("4", 32), StartCommandSHA256: hash, NodeID: "node-a", NodeGenerationSHA256: hash, MachineGeneration: 1, AssignmentEpoch: 1, GuestBootID: "11111111-1111-1111-1111-111111111111", AgentEpoch: strings.Repeat("9", 32)}, TransferID: strings.Repeat("c", 32), Action: "put", Name: "file.bin", Size: 17, ContentSHA256: hash, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	commandHash, _ := command.SHA256()
	open := Request{Open: &Operation{Action: "write", Command: command, Descriptor: &fs.Descriptor{Version: 2, TransferID: command.TransferID, CommandSHA256: commandHash, Size: 17, ContentSHA256: hash}}, Nonce: strings.Repeat("e", 64)}
	open.Grant.Payload.ExpiresAt = now.Add(time.Minute)
	answer := func(c *websocket.Conn, ok bool, refusal string) {
		t.Helper()
		var q Request
		if e := ReadJSON(ctx, c, &q); e != nil {
			t.Fatal(e)
		}
		_, h, e := q.Binding()
		if e != nil {
			t.Fatal(e)
		}
		if e := WriteJSON(ctx, c, Response{ID: q.ID, RequestSHA256: h, OK: ok, Refusal: refusal}); e != nil {
			t.Fatal(e)
		}
	}
	node := dial()
	for _, tc := range []struct {
		refusal  string
		capacity bool
	}{{noderelay.RefusalCapacity, true}, {"", false}} {
		done := make(chan error, 1)
		go func() { _, _, e := b.Call(ctx, "node-a", open); done <- e }()
		answer(node, false, tc.refusal)
		if e := <-done; !errors.Is(e, ErrUnavailable) || errors.Is(e, ErrCapacity) != tc.capacity {
			t.Fatalf("refusal %q: %v", tc.refusal, e)
		}
	}
	for _, tc := range []struct {
		name    string
		q       Request
		ok      bool
		refusal string
	}{
		{"accepted open", open, true, noderelay.RefusalCapacity},
		{"unknown refusal", open, false, "busy"},
		{"refused close", Request{Close: strings.Repeat("d", 32)}, false, noderelay.RefusalCapacity},
	} {
		done := make(chan error, 1)
		go func() { _, _, e := b.Call(ctx, "node-a", tc.q); done <- e }()
		answer(node, tc.ok, tc.refusal)
		if e := <-done; !errors.Is(e, noderelay.ErrReconnecting) {
			t.Fatalf("%s: violation answered %v", tc.name, e)
		}
		if _, _, e := node.Read(ctx); e == nil {
			t.Fatal(tc.name, "connection kept after a protocol violation")
		}
		node = dial()
	}
}
