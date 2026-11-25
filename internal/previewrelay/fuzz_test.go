package previewrelay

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
	for _, v := range []any{Response{}, DataHello{}, DataAck{}, Request{}} {
		raw, _ := json.Marshal(v)
		for target := uint8(0); target < 4; target++ {
			f.Add(raw, target, true)
		}
	}
	f.Add([]byte(`{"id":"x","ok":true,"unknown":1}`), uint8(0), true)
	// Valid messages at and one byte above the bound: seed replay then
	// catches a weakened size check without a long fuzzing run.
	for target := uint8(0); target < 4; target++ {
		f.Add(append([]byte("{}"), bytes.Repeat([]byte(" "), MaxControl-2)...), target, true)
		f.Add(append([]byte("{}"), bytes.Repeat([]byte(" "), MaxControl+1-2)...), target, true)
	}
	f.Add([]byte(`{"nonce":"n"} {}`), uint8(1), true)
	f.Add([]byte(`{"id":"`+strings.Repeat("a", 32)+`"}`), uint8(0), false)
	f.Fuzz(func(t *testing.T, raw []byte, target uint8, text bool) {
		kind := websocket.MessageText
		if !text {
			kind = websocket.MessageBinary
		}
		switch target % 4 {
		case 0:
			fuzzStrictControl[Response](t, kind, raw, MaxControl)
			fuzzUntouched[Response](t, kind, raw)
		case 1:
			fuzzStrictControl[DataHello](t, kind, raw, MaxControl)
			fuzzUntouched[DataHello](t, kind, raw)
		case 2:
			fuzzStrictControl[DataAck](t, kind, raw, MaxControl)
			fuzzUntouched[DataAck](t, kind, raw)
		default:
			fuzzStrictControl[Request](t, kind, raw, MaxControl)
			fuzzUntouched[Request](t, kind, raw)
		}
	})
}

// fuzzUntouched checks the fresh-destination contract of this decoder: a
// refused message leaves the destination as it was, an accepted one replaces
// it entirely.
func fuzzUntouched[T any](t *testing.T, kind websocket.MessageType, raw []byte) {
	t.Helper()
	var seed T
	if json.Unmarshal([]byte(`{"id":"`+strings.Repeat("e", 32)+`","nonce":"`+strings.Repeat("e", 64)+`"}`), &seed) != nil {
		return
	}
	dest := seed
	if decodeJSON(kind, raw, &dest) != nil {
		if !fuzzSameJSON(dest, seed) {
			t.Fatal("refused message changed the destination")
		}
		return
	}
	var fresh T
	if decodeJSON(kind, raw, &fresh) != nil || !fuzzSameJSON(fresh, dest) {
		t.Fatal("accepted message kept fields of the previous destination")
	}
}
