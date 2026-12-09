package httpapi

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/shapehost/shapebox/internal/guestpty"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
)

func fuzzTerminalSession() machines.TerminalSession {
	return machines.TerminalSession{ID: strings.Repeat("1", 32), OpenID: strings.Repeat("2", 32), ProjectID: strings.Repeat("3", 32), MachineID: strings.Repeat("4", 32), AssignmentID: strings.Repeat("5", 32), StartOperationID: strings.Repeat("6", 32), StartCommandSHA256: strings.Repeat("7", 64), NodeID: "node-a", NodeGenerationSHA256: strings.Repeat("8", 64), MachineGeneration: 1, AssignmentEpoch: 1, AgentEpoch: strings.Repeat("9", 32), OpenSpec: guestpty.OpenSpec{Rows: 24, Cols: 80, IdleTimeoutMS: 1000, MaxLifetimeMS: 10000}}
}

// FuzzTerminalFrame feeds browser terminal frames (after ticket
// authentication; the socket's read limit is 8 KiB) to the strict decoder and
// the frame-to-guest-request mapping. Whatever the browser sends, the guest
// request it produces is valid, carries the server-held session identity and
// open spec, carries the server's writer lease only on input and resize, and
// never input above the PTY bound. Binary messages and unknown members are
// refused.
func FuzzTerminalFrame(f *testing.F) {
	for _, fr := range []terminalFrame{{Op: "open"}, {Op: "read", Cursor: 3, MaxBytes: 4096}, {Op: "input", Sequence: 1, Data: []byte("ls\n")}, {Op: "resize", Sequence: 2, Rows: 40, Cols: 100}, {Op: "inspect"}, {Op: "close"}} {
		raw, _ := json.Marshal(fr)
		f.Add(raw, true)
	}
	f.Add([]byte(`{"op":"input","sequence":1,"data":"eA==","writer_lease":"`+strings.Repeat("b", 32)+`"}`), true)
	f.Add([]byte(`{"op":"open","identity":{}}`), true)
	f.Add([]byte(`{"op":"read","max_bytes":1}`), false)
	rec := fuzzTerminalSession()
	lease := strings.Repeat("a", 32)
	f.Fuzz(func(t *testing.T, raw []byte, text bool) {
		kind := websocket.MessageText
		if !text {
			kind = websocket.MessageBinary
		}
		var frame terminalFrame
		err := terminalDecode(kind, raw, &frame)
		if !text {
			if err == nil {
				t.Fatal("binary frame accepted")
			}
			return
		}
		if err != nil {
			return
		}
		trimmed := bytes.TrimRight(raw, " \t\r\n")
		if len(trimmed) > 2 && trimmed[len(trimmed)-1] == '}' {
			var x terminalFrame
			if terminalDecode(kind, append(append([]byte{}, trimmed[:len(trimmed)-1]...), []byte(`,"writer_lease":"x"}`)...), &x) == nil {
				t.Fatal("unknown member accepted")
			}
		}
		q, e := frame.request(rec, lease)
		if e != nil {
			return
		}
		want, _ := rec.OpenRequest()
		if q.Validate() != nil || q.Identity != want.Identity || len(q.Data) > guestpty.MaxInputBytes {
			t.Fatal("browser frame changed identity or exceeded bounds")
		}
		if (q.Op == "open") != (q.Open != nil) || (q.Open != nil && *q.Open != rec.OpenSpec) {
			t.Fatal("browser frame chose the open spec")
		}
		if (q.Op == "input" || q.Op == "resize") != (q.WriterLease == lease) || (q.WriterLease != "" && q.WriterLease != lease) {
			t.Fatal("browser frame chose the writer lease")
		}
	})
}

// FuzzNodeDecode feeds node-supplied JSON bodies to the shared strict
// decoder of node mTLS routes (observe, qualification result, command ack,
// journal retire and the other machine routes) and to the pure validators
// that run before any database work. Bodies above the 16 KiB bound are
// refused with 400; an accepted body refuses an extra unknown member and a
// trailing value; the validators never panic on decoded values.
func FuzzNodeDecode(f *testing.F) {
	at := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	obs, _ := json.Marshal(machines.RuntimeObservation{ReportKey: strings.Repeat("a", 32), OperationID: strings.Repeat("b", 32), CommandSHA256: strings.Repeat("c", 64), ObservedAt: at})
	rec, _ := json.Marshal(hostruntime.Receipt{})
	f.Add(obs, uint8(0))
	f.Add(rec, uint8(1))
	f.Add([]byte(`{"operation_id":"x","unknown":1}`), uint8(2))
	f.Add([]byte(`{} {}`), uint8(0))
	f.Add(append([]byte(`{"report_key":"`), append(bytes.Repeat([]byte("a"), 17000), '"', '}')...), uint8(0))
	f.Fuzz(func(t *testing.T, body []byte, target uint8) {
		try := func(dst any) bool {
			w := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodPost, "/v1/nodes/commands/observe", bytes.NewReader(body))
			ok := decode(w, r, dst)
			if ok == (w.Code == 400) {
				t.Fatalf("decode=%v with status %d", ok, w.Code)
			}
			if ok && len(body) > 16384 {
				t.Fatalf("accepted a %d-byte body", len(body))
			}
			return ok
		}
		strictAgain := func(dst any, suffix string) bool {
			trimmed := bytes.TrimRight(body, " \t\r\n")
			if len(trimmed) < 2 || trimmed[len(trimmed)-1] != '}' {
				return false
			}
			extended := append(append([]byte{}, trimmed[:len(trimmed)-1]...), suffix...)
			w := httptest.NewRecorder()
			return decode(w, httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(extended)), dst)
		}
		switch target % 3 {
		case 0:
			var in machines.RuntimeObservation
			if try(&in) {
				_ = in.Status.ValidObservation()
				var x machines.RuntimeObservation
				if strictAgain(&x, `,"fuzz_unknown_member":1}`) {
					t.Fatal("unknown member accepted")
				}
			}
		case 1:
			var in hostruntime.Receipt
			if try(&in) {
				_ = in.ValidQualificationEvidence()
				_ = in.ValidSmokeEvidence()
				var x hostruntime.Receipt
				if strictAgain(&x, `,"fuzz_unknown_member":1}`) {
					t.Fatal("unknown member accepted")
				}
			}
		default:
			var in struct {
				OperationID string `json:"operation_id"`
				ReceiptHash string `json:"receipt_sha256"`
			}
			if try(&in) {
				w := httptest.NewRecorder()
				if decode(w, httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(append(append([]byte{}, body...), ' ', '1'))), &in) {
					t.Fatal("trailing value accepted")
				}
			}
		}
	})
}
