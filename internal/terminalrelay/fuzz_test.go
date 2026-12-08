package terminalrelay

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestpty"
)

// fuzzRequests mirrors fixtureRequest (broker_test.go) for *testing.F: one
// discovery request and one PTY read request with well-formed grants.
func fuzzRequests(f *testing.F) []Request {
	key, e := executiongrant.GenerateKey()
	if e != nil {
		f.Fatal(e)
	}
	s, e := executiongrant.NewSigner(key)
	if e != nil {
		f.Fatal(e)
	}
	c := guestpty.Discovery{Version: 1, ProjectID: strings.Repeat("1", 32), MachineID: strings.Repeat("2", 32), AssignmentID: strings.Repeat("3", 32), StartOperationID: strings.Repeat("4", 32), StartCommandSHA256: strings.Repeat("a", 64), NodeID: "node-a", NodeGenerationSHA256: strings.Repeat("b", 64), MachineGeneration: 1, AssignmentEpoch: 1}
	h, _ := c.SHA256()
	g, e := s.SignPTYDiscovery(h, c.NodeID, c.NodeGenerationSHA256, c.StartOperationID, time.Now().UTC())
	if e != nil {
		f.Fatal(e)
	}
	out := []Request{{Sequence: 1, Version: 1, ID: strings.Repeat("f", 32), Discovery: &c, Grant: g}}
	q := guestpty.Request{Version: 1, Op: "read", Identity: guestpty.Identity{SessionID: strings.Repeat("5", 32), OpenID: strings.Repeat("6", 32), ProjectID: c.ProjectID, MachineID: c.MachineID, AssignmentID: c.AssignmentID, StartOperationID: c.StartOperationID, StartCommandSHA256: c.StartCommandSHA256, NodeID: c.NodeID, NodeGenerationSHA256: c.NodeGenerationSHA256, MachineGeneration: 1, AssignmentEpoch: 1, AgentEpoch: strings.Repeat("7", 32)}, Cursor: 3, MaxBytes: 64}
	ph, e := q.SHA256()
	if e != nil {
		f.Fatal(e)
	}
	pg, e := s.SignPTY(ph, q.Identity.NodeID, q.Identity.NodeGenerationSHA256, q.Identity.StartOperationID, q.Identity.SessionID, time.Now().UTC())
	if e != nil {
		f.Fatal(e)
	}
	out = append(out, Request{Sequence: 2, Version: 1, ID: strings.Repeat("e", 32), PTY: &q, Grant: pg})
	for _, r := range out {
		if r.Validate() != nil {
			f.Fatal("fuzz request fixture invalid")
		}
	}
	return out
}

// FuzzResponse feeds node relay responses to the control plane's strict
// decoder and its binding check. The node is less trusted than the control
// plane: binary and oversized messages are refused before decoding, an
// accepted message refuses unknown members, and a response that passes
// ValidateFor is bound to the request ID, carries exactly the payload the
// request asked for, and stays within the message bound.
func FuzzResponse(f *testing.F) {
	requests := fuzzRequests(f)
	for i, q := range requests {
		var r Response
		if q.Discovery != nil {
			r = response(q)
		} else {
			h, _ := q.PTY.SHA256()
			r = Response{Version: 1, ID: q.ID, PTY: &guestpty.Result{Version: 1, SessionID: q.PTY.Identity.SessionID, AgentEpoch: q.PTY.Identity.AgentEpoch, RequestSHA256: h, Status: "running", FirstOffset: 0, NextOffset: 8, Data: []byte("hello")}}
		}
		raw, _ := json.Marshal(r)
		f.Add(raw, uint8(i), true)
		raw, _ = json.Marshal(Response{Version: 1, ID: q.ID, ErrorCode: "busy"})
		f.Add(raw, uint8(i), true)
	}
	f.Add([]byte(`{"version":1,"id":"`+strings.Repeat("f", 32)+`","error_code":"busy","x":1}`), uint8(0), true)
	// A valid message one byte above the bound: seed replay then catches a
	// weakened size check without a long fuzzing run.
	f.Add(append([]byte("{}"), bytes.Repeat([]byte(" "), MaxMessageBytes+1-2)...), uint8(0), true)
	f.Fuzz(func(t *testing.T, raw []byte, which uint8, text bool) {
		kind := websocket.MessageText
		if !text {
			kind = websocket.MessageBinary
		}
		var r Response
		err := decode(kind, raw, &r)
		if kind != websocket.MessageText || len(raw) > MaxMessageBytes {
			if err == nil {
				t.Fatal("accepted a binary or oversized message")
			}
			return
		}
		if err != nil {
			return
		}
		trimmed := bytes.TrimRight(raw, " \t\r\n")
		if len(trimmed) > 2 && trimmed[len(trimmed)-1] == '}' && len(trimmed)+24 <= MaxMessageBytes {
			var x Response
			if decode(websocket.MessageText, append(append([]byte{}, trimmed[:len(trimmed)-1]...), []byte(`,"fuzz_unknown_member":1}`)...), &x) == nil {
				t.Fatal("unknown member accepted")
			}
		}
		q := requests[int(which)%len(requests)]
		if r.ValidateFor(q) != nil {
			return
		}
		if r.ID != q.ID || r.Version != 1 {
			t.Fatal("accepted a response for another request")
		}
		if r.ErrorCode != "" {
			if r.Discovery != nil || r.PTY != nil {
				t.Fatal("refusal carries a payload")
			}
		} else if (q.Discovery != nil) != (r.Discovery != nil) || (q.PTY != nil) != (r.PTY != nil) {
			t.Fatal("payload kind differs from the request")
		}
		if r.PTY != nil && (len(r.PTY.Data) > q.PTY.MaxBytes || r.PTY.ValidateFor(*q.PTY) != nil) {
			t.Fatal("PTY payload outside the request")
		}
		back, _ := json.Marshal(r)
		if len(back) > MaxMessageBytes {
			t.Fatalf("accepted %d-byte response", len(back))
		}
		var again Response
		if decode(websocket.MessageText, back, &again) != nil || again.ValidateFor(q) != nil {
			t.Fatal("accepted response does not round trip")
		}
	})
}
