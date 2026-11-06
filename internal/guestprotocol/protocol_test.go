package guestprotocol

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestRejectMalformedFrames(t *testing.T) {
	cases := [][]byte{{0, 1, 0, 1}, {0, 0, 0, 0}, {0, 0, 0, 2, '{'}}
	for _, raw := range []string{`{"version":1,"id":"x","op":"ready","extra":true}`, `{"version":1,"id":"x","op":"ready"} {}`,
		`{"version":1,"id":"x","op":"clock_sync","clock":{"unix_seconds":1700000000.5}}`,
		`{"version":1,"id":"x","op":"clock_sync","clock":{"unix_seconds":9223372036854775808}}`,
		`{"version":1,"id":"x","op":"clock_sync","clock":{"unix_seconds":1700000000,"nanoseconds":2147483648}}`,
		`{"version":1,"id":"x","op":"clock_sync","clock":{"unix_seconds":1700000000,"unexpected":1}}`} {
		var b bytes.Buffer
		binary.Write(&b, binary.BigEndian, uint32(len(raw)))
		b.WriteString(raw)
		cases = append(cases, b.Bytes())
	}
	for i, b := range cases {
		var req Request
		if ReadFrame(bytes.NewReader(b), &req) == nil {
			t.Fatalf("case %d accepted", i)
		}
	}
}
func TestFrameRoundtrip(t *testing.T) {
	var b bytes.Buffer
	req := Request{Version: 1, ID: "a", Op: "ready"}
	if err := WriteFrame(&b, req); err != nil {
		t.Fatal(err)
	}
	var got Request
	if err := ReadFrame(&b, &got); err != nil {
		t.Fatal(err)
	}
	if got.ID != req.ID || got.Op != req.Op {
		t.Fatalf("wrong request: %+v", got)
	}
}
