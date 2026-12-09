package guestprotocol

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"io"
	"runtime"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/guestpty"
)

// countingReader reports how many bytes a parser consumed from the peer.
type countingReader struct {
	r io.Reader
	n int
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, e := c.r.Read(p)
	c.n += n
	return n, e
}

func allocatedBytes(run func()) uint64 {
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	run()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

func frame(body []byte) []byte {
	var h [4]byte
	binary.BigEndian.PutUint32(h[:], uint32(len(body)))
	return append(h[:], body...)
}

// FuzzReadFrame feeds guest-controlled bytes to the host-side reader of guest
// responses (hostruntime guestRequest and the exec/PTY/file round trips). The
// guest is untrusted: the reader must never consume past one frame, never
// allocate in proportion to a declared length above MaxFrame, reject unknown
// fields and trailing JSON, and decode only values that survive a round trip.
func FuzzReadFrame(f *testing.F) {
	uid := uint32(0)
	exit := 3
	seeds := []any{
		Response{Version: 1, ID: "v1", Exec: &ExecResult{Stdout: []byte("hi\n")}},
		Response{Version: 1, Error: "invalid_request"},
		Response{Version: 1, ID: "ready", PTYAgentEpoch: "0123456789abcdef0123456789abcdef", Capabilities: []string{"ready", "exec-v1", "protocol-v2", "exec-job-v1"}},
		Response{Version: 1, ID: "clock", Clock: &ClockRequest{UnixSeconds: 1793923200, Nanoseconds: 123456789}},
		Response{Version: 2, ID: strings.Repeat("a", 32), ExecJob: &ExecJobStatus{JobID: strings.Repeat("a", 32), AgentEpoch: strings.Repeat("b", 32), RequestSHA256: strings.Repeat("c", 64), State: "exited", ExitCode: &exit, Stdout: []byte("out"), StdoutBytes: 3}},
		Response{Version: 1, ID: "pty", PTY: &guestpty.Result{Version: 1, SessionID: strings.Repeat("1", 32), AgentEpoch: strings.Repeat("7", 32), RequestSHA256: strings.Repeat("a", 64), Status: "running", NextOffset: 5, Data: []byte("hello")}},
		Request{Version: 1, ID: "v1", Op: "exec", Exec: &ExecRequest{Argv: []string{"/bin/echo"}, UID: &uid, GID: &uid, Env: []string{}, Cwd: "/", TimeoutMS: 1000, MaxOutputBytes: 4096}},
	}
	for _, s := range seeds {
		raw, _ := json.Marshal(s)
		f.Add(frame(raw))
	}
	f.Add(frame([]byte(`{"version":1,"unknown":1}`)))
	f.Add(frame([]byte(`{"version":1}{"version":1}`)))
	f.Add(frame([]byte(`{"version":1} `)))
	f.Add([]byte{0, 0, 0, 0})
	f.Add([]byte{0xff, 0xff, 0xff, 0xff, '{'})
	f.Add([]byte{0, 1, 0, 1, '{'})
	f.Fuzz(func(t *testing.T, stream []byte) {
		src := &countingReader{r: bytes.NewReader(stream)}
		var got Response
		var err error
		alloc := allocatedBytes(func() { err = ReadFrame(src, &got) })
		// The JSON decoder allocates a small multiple of the frame; a declared
		// length above MaxFrame must not be allocated or read at all.
		if alloc > 16*MaxFrame {
			t.Fatalf("allocated %d bytes for a frame bounded by %d", alloc, MaxFrame)
		}
		if len(stream) >= 4 {
			declared := binary.BigEndian.Uint32(stream[:4])
			if declared == 0 || declared > MaxFrame {
				if err == nil || src.n != 4 {
					t.Fatalf("declared length %d: err=%v consumed=%d", declared, err, src.n)
				}
				return
			}
			if src.n > 4+int(declared) {
				t.Fatalf("consumed %d bytes past a %d-byte frame", src.n, declared)
			}
		}
		if err != nil {
			return
		}
		body := stream[4:src.n]
		if len(body) != int(binary.BigEndian.Uint32(stream[:4])) {
			t.Fatalf("accepted a frame of %d bytes declared %d", len(body), binary.BigEndian.Uint32(stream[:4]))
		}
		// Round trip: the decoded value re-encodes into a frame that decodes
		// to the same value.
		var again bytes.Buffer
		if e := WriteFrame(&again, got); e != nil {
			// A value decoded from <= MaxFrame bytes can re-encode larger only
			// through escaping; it must then be refused, never truncated.
			if raw, _ := json.Marshal(got); len(raw) <= MaxFrame {
				t.Fatalf("re-encode refused: %v", e)
			}
			return
		}
		var back Response
		if e := ReadFrame(&again, &back); e != nil || normalize(got) != normalize(back) {
			t.Fatalf("round trip differs: %v\n%#v\n%#v", e, got, back)
		}
		// Strictness: the accepted body plus an unknown member must fail, and
		// so must the body followed by a second JSON value.
		trimmed := bytes.TrimRight(body, " \t\r\n")
		if len(trimmed) > 1 && trimmed[len(trimmed)-1] == '}' && !bytes.Equal(bytes.TrimSpace(trimmed), []byte("{}")) {
			extended := append(append([]byte{}, trimmed[:len(trimmed)-1]...), []byte(`,"fuzz_unknown_member":1}`)...)
			var x Response
			if len(extended) <= MaxFrame && ReadFrame(bytes.NewReader(frame(extended)), &x) == nil {
				t.Fatalf("unknown member accepted: %s", extended)
			}
		}
		if len(body)+2 <= MaxFrame {
			var x Response
			if ReadFrame(bytes.NewReader(frame(append(append([]byte{}, body...), []byte(" 1")...))), &x) == nil {
				t.Fatal("trailing JSON accepted")
			}
		}
	})
}

// normalize maps empty and nil slices to one form; JSON cannot distinguish
// an omitted omitempty slice from an empty one.
func normalize(r Response) string {
	raw, _ := json.Marshal(r)
	return string(raw)
}
