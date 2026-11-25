package filestreamrelay

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

// padTo pads a valid control message with whitespace to exactly size bytes.
func padTo(t *testing.T, msg []byte, size int) []byte {
	t.Helper()
	if len(msg) > size {
		t.Fatalf("message of %d bytes above %d", len(msg), size)
	}
	return append(append([]byte{}, msg...), bytes.Repeat([]byte(" "), size-len(msg))...)
}

// readOne sends msg as one text message and returns what ReadJSON reported
// for a Request destination.
func readOne(t *testing.T, msg []byte) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	got := make(chan error, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, e := websocket.Accept(w, r, nil)
		if e != nil {
			got <- e
			return
		}
		defer c.CloseNow()
		var v Request
		got <- ReadJSON(ctx, c, &v)
	}))
	defer server.Close()
	c, _, e := websocket.Dial(ctx, "ws"+strings.TrimPrefix(server.URL, "http"), nil)
	if e != nil {
		t.Fatal(e)
	}
	defer c.CloseNow()
	_ = c.Write(ctx, websocket.MessageText, msg)
	select {
	case e = <-got:
		return e
	case <-ctx.Done():
		t.Fatal("ReadJSON did not return")
		return nil
	}
}

// TestReadJSONControlBound pins both control bounds of the split reader
// (SEC-14). The socket read limit refuses a message above MaxWarmControl
// while reading it, before it is buffered whole and decoded; the decoder
// refuses it on its own; and a request without a warm cleanup keeps the
// ordinary MaxControl bound.
func TestReadJSONControlBound(t *testing.T) {
	warm, _ := json.Marshal(Request{ID: strings.Repeat("a", 32), Sequence: 1, WarmCleanup: &WarmOperation{Action: "prepare"}})
	plain, _ := json.Marshal(Request{ID: strings.Repeat("a", 32), Sequence: 1})
	if e := readOne(t, padTo(t, warm, MaxWarmControl)); e != nil {
		t.Fatalf("warm request at the bound refused: %v", e)
	}
	if e := readOne(t, padTo(t, warm, MaxWarmControl+1)); !errors.Is(e, websocket.ErrMessageTooBig) {
		t.Fatalf("warm request above the bound: %v, want the read limit", e)
	}
	if e := readOne(t, padTo(t, plain, MaxControl)); e != nil {
		t.Fatalf("request at the ordinary bound refused: %v", e)
	}
	if e := readOne(t, padTo(t, plain, MaxControl+1)); !errors.Is(e, ErrUnavailable) {
		t.Fatalf("request without warm cleanup above the ordinary bound: %v", e)
	}
	var v Request
	if e := decodeJSON(websocket.MessageText, padTo(t, warm, MaxWarmControl+1), &v); !errors.Is(e, ErrUnavailable) {
		t.Fatalf("decoder accepted a message above the warm bound: %v", e)
	}
	var r Response
	if e := decodeJSON(websocket.MessageText, padTo(t, []byte("{}"), MaxControl+1), &r); !errors.Is(e, ErrUnavailable) {
		t.Fatalf("decoder accepted a response above the ordinary bound: %v", e)
	}
}
