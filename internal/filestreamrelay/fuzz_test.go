package filestreamrelay

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/coder/websocket"
)

func fuzzSameJSON(a, b any) bool {
	x, e1 := json.Marshal(a)
	y, e2 := json.Marshal(b)
	return e1 == nil && e2 == nil && bytes.Equal(x, y)
}

// fuzzStrictControl checks one decode of a control message into a fresh *T.
func fuzzStrictControl[T any](t *testing.T, kind websocket.MessageType, raw []byte, limit int) {
	t.Helper()
	var got T
	err := decodeJSON(kind, raw, &got)
	if kind != websocket.MessageText || len(raw) > limit {
		if err == nil {
			t.Fatalf("accepted kind %v length %d above %d", kind, len(raw), limit)
		}
		return
	}
	if err != nil {
		return
	}
	// Round trip: the accepted value re-encodes and decodes to the same value.
	back, e := json.Marshal(got)
	if e != nil {
		t.Fatal(e)
	}
	// Go escapes <, > and & on encode, so a re-encoding can outgrow the
	// accepted message; only a re-encoding no longer than it must decode.
	var again T
	if e := decodeJSON(websocket.MessageText, back, &again); (e != nil && len(back) <= len(raw)) || (e == nil && !fuzzSameJSON(again, got)) {
		t.Fatalf("accepted control does not round trip: %s", back)
	}
	trimmed := bytes.TrimRight(raw, " \t\r\n")
	if len(trimmed) > 2 && trimmed[len(trimmed)-1] == '}' && len(trimmed)+24 <= limit {
		var x T
		if decodeJSON(websocket.MessageText, append(append([]byte{}, trimmed[:len(trimmed)-1]...), []byte(`,"fuzz_unknown_member":1}`)...), &x) == nil {
			t.Fatal("unknown member accepted")
		}
	}
	if len(raw)+2 <= limit {
		var x T
		if decodeJSON(websocket.MessageText, append(append([]byte{}, raw...), ' ', '1'), &x) == nil {
			t.Fatal("trailing value accepted")
		}
	}
}

// FuzzDecodeJSON feeds control messages to the strict decoder behind
// ReadJSON. The control plane reads node responses and data-socket hellos
// with it (the node is less trusted than the control plane); the node reads
// control-plane requests. Binary and oversized messages are refused before
// decoding; accepted messages round-trip and refuse unknown members and
// trailing values.
func FuzzDecodeJSON(f *testing.F) {
	for _, v := range []any{Response{ID: strings.Repeat("a", 32), RequestSHA256: strings.Repeat("b", 64), OK: true}, DataHello{Nonce: strings.Repeat("c", 64), AttachmentID: strings.Repeat("d", 32), RequestSHA256: strings.Repeat("b", 64)}, Request{ID: strings.Repeat("a", 32), Sequence: 1, Close: strings.Repeat("b", 64)}, Request{ID: strings.Repeat("a", 32), Sequence: 1, WarmCleanup: &WarmOperation{Action: "prepare"}}} {
		raw, _ := json.Marshal(v)
		for target := uint8(0); target < 3; target++ {
			f.Add(raw, target, true)
		}
	}
	f.Add([]byte(`{"id":"x","ok":true,"unknown":1}`), uint8(0), true)
	// Valid messages at and one byte above each bound: seed replay then
	// catches a weakened size check without a long fuzzing run. A request
	// without warm cleanup above MaxControl must be refused (target 2).
	for target := uint8(0); target < 3; target++ {
		f.Add(append([]byte("{}"), bytes.Repeat([]byte(" "), MaxControl-2)...), target, true)
		f.Add(append([]byte("{}"), bytes.Repeat([]byte(" "), MaxControl+1-2)...), target, true)
	}
	warm, _ := json.Marshal(Request{ID: strings.Repeat("a", 32), Sequence: 1, WarmCleanup: &WarmOperation{Action: "prepare"}})
	f.Add(append(warm, bytes.Repeat([]byte(" "), MaxWarmControl-len(warm))...), uint8(2), true)
	f.Add(append(warm, bytes.Repeat([]byte(" "), MaxWarmControl+1-len(warm))...), uint8(2), true)
	f.Add([]byte(`{"nonce":"n"} {}`), uint8(1), true)
	f.Add([]byte(`{"id":"`+strings.Repeat("a", 32)+`"}`), uint8(0), false)
	f.Fuzz(func(t *testing.T, raw []byte, target uint8, text bool) {
		kind := websocket.MessageText
		if !text {
			kind = websocket.MessageBinary
		}
		switch target % 3 {
		case 0:
			fuzzStrictControl[Response](t, kind, raw, MaxControl)
		case 1:
			fuzzStrictControl[DataHello](t, kind, raw, MaxControl)
		default:
			// A request may use the warm-cleanup bound only when it carries a
			// warm cleanup; every other request keeps the ordinary bound.
			var q Request
			if decodeJSON(kind, raw, &q) == nil && q.WarmCleanup == nil && len(raw) > MaxControl {
				t.Fatalf("accepted a %d-byte request without warm cleanup", len(raw))
			}
			fuzzStrictControl[Request](t, kind, raw, MaxWarmControl)
		}
	})
}
