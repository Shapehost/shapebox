package guestpty

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"testing"
)

// fuzzRequest derives one valid request per operation from the contract
// fixture; the fuzzer chooses the operation and the read window.
func fuzzRequest(op byte, cursor uint64, maxBytes uint16) Request {
	q := fixture()
	switch op % 6 {
	case 0:
	case 1:
		q.Open, q.Op, q.Cursor, q.MaxBytes = nil, "read", cursor, int(maxBytes)%MaxReadBytes+1
	case 2:
		q.Open, q.Op, q.WriterLease, q.Sequence, q.Data = nil, "input", strings.Repeat("8", 32), 1, []byte("ls\n")
	case 3:
		q.Open, q.Op, q.WriterLease, q.Sequence, q.Rows, q.Cols = nil, "resize", strings.Repeat("8", 32), 2, 40, 120
	case 4:
		q.Open, q.Op = nil, "inspect"
	default:
		q.Open, q.Op = nil, "close"
	}
	return q
}

func strictResult(raw []byte) (Result, bool) {
	var r Result
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&r) != nil || d.Decode(&struct{}{}) != io.EOF {
		return Result{}, false
	}
	return r, true
}

// FuzzResultValidateFor checks the host's acceptance of guest PTY results
// (hostruntime PTY round trip and the node relay). Output bytes come from an
// untrusted guest; an accepted result must keep the cursor arithmetic the
// gateway relies on: data only for reads, never more than requested, the next
// offset exactly after the delivered bytes, leases only from open, and gaps
// only forward of the requested cursor.
func FuzzResultValidateFor(f *testing.F) {
	for op := byte(0); op < 6; op++ {
		q := fuzzRequest(op, 7, 512)
		h, _ := q.SHA256()
		results := []Result{
			{Version: 1, SessionID: q.Identity.SessionID, AgentEpoch: q.Identity.AgentEpoch, RequestSHA256: h, Status: "running", FirstOffset: 0, NextOffset: 12},
			{Version: 1, SessionID: q.Identity.SessionID, AgentEpoch: q.Identity.AgentEpoch, RequestSHA256: h, Status: "rejected", ErrorCode: "busy"},
		}
		switch q.Op {
		case "open":
			results = append(results, Result{Version: 1, SessionID: q.Identity.SessionID, AgentEpoch: q.Identity.AgentEpoch, RequestSHA256: h, Status: "running", WriterLease: strings.Repeat("9", 32), Rows: 24, Cols: 80})
		case "read":
			results = append(results,
				Result{Version: 1, SessionID: q.Identity.SessionID, AgentEpoch: q.Identity.AgentEpoch, RequestSHA256: h, Status: "running", FirstOffset: 0, NextOffset: 12, Data: []byte("hello")},
				Result{Version: 1, SessionID: q.Identity.SessionID, AgentEpoch: q.Identity.AgentEpoch, RequestSHA256: h, Status: "gap", ErrorCode: "output_gap", FirstOffset: 9, NextOffset: 9})
		}
		for _, r := range results {
			raw, _ := json.Marshal(r)
			f.Add(raw, op, uint64(7), uint16(512))
		}
	}
	f.Fuzz(func(t *testing.T, raw []byte, op byte, cursor uint64, maxBytes uint16) {
		q := fuzzRequest(op, cursor, maxBytes)
		if q.Validate() != nil {
			return
		}
		r, ok := strictResult(raw)
		if !ok || r.ValidateFor(q) != nil {
			return
		}
		h, _ := q.SHA256()
		if r.RequestSHA256 != h || r.SessionID != q.Identity.SessionID || r.AgentEpoch != q.Identity.AgentEpoch {
			t.Fatal("accepted a result bound to another request")
		}
		if r.FirstOffset > r.NextOffset {
			t.Fatalf("first offset %d after next offset %d", r.FirstOffset, r.NextOffset)
		}
		if len(r.Data) > 0 && (q.Op != "read" || len(r.Data) > q.MaxBytes) {
			t.Fatalf("accepted %d bytes for %s max %d", len(r.Data), q.Op, q.MaxBytes)
		}
		if q.Op == "read" && (r.Status == "running" || r.Status == "exited" || r.Status == "closed") {
			if q.Cursor < r.FirstOffset || r.NextOffset-q.Cursor != uint64(len(r.Data)) || r.NextOffset < q.Cursor {
				t.Fatalf("cursor %d data %d next %d first %d", q.Cursor, len(r.Data), r.NextOffset, r.FirstOffset)
			}
		}
		if r.Status == "gap" && (q.Op != "read" || r.FirstOffset <= q.Cursor || len(r.Data) != 0) {
			t.Fatalf("gap result cursor %d first %d", q.Cursor, r.FirstOffset)
		}
		if r.WriterLease != "" && q.Op != "open" {
			t.Fatal("writer lease accepted outside open")
		}
		// Round trip: the accepted result re-encodes within the envelope and
		// is accepted again unchanged.
		back, _ := json.Marshal(r)
		if len(back) > MaxEnvelopeBytes {
			t.Fatalf("accepted result of %d bytes", len(back))
		}
		again, ok := strictResult(back)
		if !ok || again.ValidateFor(q) != nil {
			t.Fatal("accepted result does not round trip")
		}
		if again2, _ := json.Marshal(again); !bytes.Equal(again2, back) {
			t.Fatal("round trip changed the result")
		}
	})
}
