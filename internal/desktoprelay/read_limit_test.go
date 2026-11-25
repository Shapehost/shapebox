package desktoprelay

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

// paddedControl is a valid control message of exactly size bytes: an empty
// object followed by whitespace, which the strict decoder accepts.
func paddedControl(size int) []byte {
	return append([]byte("{}"), bytes.Repeat([]byte(" "), size-2)...)
}

// readOne sends msg as one text message and returns what ReadJSON reported.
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
		var v Response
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

// TestReadJSONControlBound pins the control bound at both layers of the
// split reader (SEC-14): the socket read limit refuses a message above
// MaxControl while reading it, before the message is buffered whole and
// decoded, and the decoder behind it refuses the same message on its own.
func TestReadJSONControlBound(t *testing.T) {
	if e := readOne(t, paddedControl(MaxControl)); e != nil {
		t.Fatalf("message at the bound refused: %v", e)
	}
	if e := readOne(t, paddedControl(MaxControl+1)); !errors.Is(e, websocket.ErrMessageTooBig) {
		t.Fatalf("message above the bound: %v, want the read limit", e)
	}
	var v Response
	if e := decodeJSON(websocket.MessageText, paddedControl(MaxControl), &v); e != nil {
		t.Fatalf("decoder refused a message at the bound: %v", e)
	}
	if e := decodeJSON(websocket.MessageText, paddedControl(MaxControl+1), &v); !errors.Is(e, ErrUnavailable) {
		t.Fatalf("decoder accepted a message above the bound: %v", e)
	}
}
