package guestprotocol

import (
	"bytes"
	"encoding/json"
	"testing"
)

// TestV1FramesKeepPreJobEncoding pins the exact version-1 wire bytes that
// existed before long-running exec jobs (protocol v2) were added. It runs
// without root, unlike the agent-level negotiation test. The expected
// strings were produced by the pre-job tree (00e4a1d7); a v1 frame must never
// gain an exec_job member, in a request or a response.
func TestV1FramesKeepPreJobEncoding(t *testing.T) {
	uid, gid := uint32(1000), uint32(1000)
	golden := []struct {
		name  string
		value any
		want  string
	}{
		{"exec request", Request{Version: 1, ID: "v1", Op: "exec", Exec: &ExecRequest{Argv: []string{"/bin/echo", "hi"}, UID: &uid, GID: &gid, Env: []string{"PATH=/bin"}, Cwd: "/", TimeoutMS: 1000, MaxOutputBytes: 4096}},
			`{"version":1,"id":"v1","op":"exec","exec":{"argv":["/bin/echo","hi"],"uid":1000,"gid":1000,"env":["PATH=/bin"],"cwd":"/","timeout_ms":1000,"max_output_bytes":4096}}`},
		{"ready request", Request{Version: 1, ID: "ready", Op: "ready"},
			`{"version":1,"id":"ready","op":"ready"}`},
		{"exec response", Response{Version: 1, ID: "v1", Exec: &ExecResult{Stdout: []byte("hi\n")}},
			`{"version":1,"id":"v1","exec":{"stdout":"aGkK","exit_code":0,"timed_out":false,"canceled":false,"truncated":false}}`},
		{"error response", Response{Version: 1, Error: "invalid_request"},
			`{"version":1,"error":"invalid_request"}`},
		{"ready response", Response{Version: 1, ID: "ready", PTYAgentEpoch: "0123456789abcdef0123456789abcdef", Capabilities: []string{"ready", "exec-v1"}},
			`{"pty_agent_epoch":"0123456789abcdef0123456789abcdef","version":1,"id":"ready","capabilities":["ready","exec-v1"]}`},
	}
	for _, g := range golden {
		raw, err := json.Marshal(g.value)
		if err != nil || string(raw) != g.want {
			t.Fatalf("%s encoding changed:\n got %s\nwant %s", g.name, raw, g.want)
		}
		// The framed bytes are the 4-byte length prefix and exactly this JSON.
		var frame bytes.Buffer
		if err = WriteFrame(&frame, g.value); err != nil || !bytes.Equal(frame.Bytes()[4:], raw) {
			t.Fatalf("%s frame body differs from its JSON encoding", g.name)
		}
	}
}
