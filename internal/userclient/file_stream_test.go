package userclient

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/shapehost/shapebox/internal/guestfile"
	fs "github.com/shapehost/shapebox/internal/guestfilestream"
)

func TestFileTransferLostReplyMetadataOnlyIdentity(t *testing.T) {
	var bodies [][]byte
	project, machine, id := strings.Repeat("a", 32), strings.Repeat("b", 32), strings.Repeat("c", 32)
	in := FileTransferInput{Action: "put", Name: "private-name", Size: 40000, ContentSHA256: strings.Repeat("d", 64)}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/login" {
			loginResponse(w)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		bodies = append(bodies, raw)
		if len(bodies) == 1 {
			conn, _, _ := w.(http.Hijacker).Hijack()
			conn.Close()
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"transfer": FileTransfer{ID: id, Input: in, Phase: "pending_discovery"}})
	}))
	defer server.Close()
	dir := privateDir(t)
	c := openTest(t, server.URL, dir)
	defer c.Close()
	if e := c.Login(context.Background(), "test@example.test", "password"); e != nil {
		t.Fatal(e)
	}
	if _, e := c.CreateFileTransfer(context.Background(), "retry", project, machine, in); e == nil {
		t.Fatal("lost reply accepted")
	}
	if _, e := c.CreateFileTransfer(context.Background(), "retry", project, machine, in); e != nil {
		t.Fatal(e)
	}
	if len(bodies) != 2 || !bytes.Equal(bodies[0], bodies[1]) {
		t.Fatal("identity changed")
	}
	raw, e := os.ReadFile(filepath.Join(dir, "request-stream-retry.json"))
	if e != nil || bytes.Contains(raw, []byte("private-name")) {
		t.Fatal("input persisted")
	}
	in.Size++
	if _, e := c.CreateFileTransfer(context.Background(), "retry", project, machine, in); e == nil || len(bodies) != 2 {
		t.Fatal("changed input replayed")
	}
}
func streamRecord(action string, data []byte) FileTransfer {
	id := strings.Repeat("a", 32)
	hash := strings.Repeat("b", 64)
	now := time.Now().UTC()
	in := FileTransferInput{Action: action, Name: "sample", MaxBytes: fs.MaxFileBytes}
	if action == "put" {
		in.MaxBytes = 0
		in.Size = int64(len(data))
		in.ContentSHA256 = guestfile.ContentHash(data)
	}
	c := fs.Command{Version: 2, Runtime: fs.Runtime{GuestBootID: "11111111-1111-4111-8111-111111111111", AgentEpoch: id, ProjectID: id, MachineID: id, AssignmentID: id, StartOperationID: id, StartCommandSHA256: hash, NodeID: "node", NodeGenerationSHA256: hash, MachineGeneration: 1, AssignmentEpoch: 1}, TransferID: id, Action: action, Name: in.Name, Size: in.Size, MaxBytes: in.MaxBytes, ContentSHA256: in.ContentSHA256, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	h, _ := c.SHA256()
	d := fs.Descriptor{Version: 2, TransferID: id, CommandSHA256: h, Size: int64(len(data)), ContentSHA256: guestfile.ContentHash(data)}
	return FileTransfer{ID: id, Input: in, Command: &c, Descriptor: &d, Phase: "prepared"}
}

// Return an error with the final bytes, then EOF if asked again.
type interruptedUpload struct{ *bytes.Reader }

func (s interruptedUpload) Read(p []byte) (int, error) {
	n, err := s.Reader.Read(p)
	if n > 0 && s.Len() == 0 {
		return n, io.ErrClosedPipe
	}
	return n, err
}

func TestFileTransferBinaryStreamsAndReceiptBinding(t *testing.T) {
	for _, action := range []string{"put", "get"} {
		for _, scenario := range []string{"valid", "bad", "receipt"} {
			bad := scenario != "valid"
			t.Run(action+"-"+scenario, func(t *testing.T) {
				data := bytes.Repeat([]byte("streaming-payload"), 8192)
				record := streamRecord(action, data)
				done := make(chan error, 1)
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path == "/v1/login" {
						loginResponse(w)
						return
					}
					if strings.HasSuffix(r.URL.Path, "/tickets") {
						json.NewEncoder(w).Encode(map[string]any{"ticket": "secret-ticket", "expires_at": time.Now().Add(time.Minute)})
						return
					}
					ws, e := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{"shapebox-file-stream-v2"}})
					if e != nil {
						done <- e
						return
					}
					defer ws.CloseNow()
					kind, raw, e := ws.Read(r.Context())
					if e != nil {
						done <- e
						return
					}
					if kind != websocket.MessageText || !bytes.Contains(raw, []byte("secret-ticket")) {
						done <- fs.ErrInvalid
						return
					}
					conn := websocket.NetConn(r.Context(), ws, websocket.MessageBinary)
					defer conn.Close()
					ws.SetReadLimit(128 << 10)
					status := fs.Status{Command: *record.Command, Descriptor: record.Descriptor, State: "prepared"}
					if action == "put" {
						var received bytes.Buffer
						e = fs.ReceivePayload(&received, conn, *record.Descriptor)
						if e == nil && !bytes.Equal(received.Bytes(), data) {
							e = fs.ErrInvalid
						}
					} else {
						e = fs.SendPayload(conn, bytes.NewReader(data), *record.Descriptor)
						dh, _ := record.Descriptor.SHA256()
						status.State = "streamed"
						status.Receipt = &fs.Receipt{Version: 2, TransferID: record.ID, CommandSHA256: record.Descriptor.CommandSHA256, DescriptorSHA256: dh, State: "streamed", CompletedAt: time.Now().UTC()}
					}
					switch scenario {
					case "bad":
						status.Command.MachineGeneration++
					case "receipt":
						if action == "put" {
							dh, _ := record.Descriptor.SHA256()
							status.Receipt = &fs.Receipt{Version: 2, TransferID: record.ID, CommandSHA256: record.Descriptor.CommandSHA256, DescriptorSHA256: dh, State: "committed", CompletedAt: time.Now().UTC()}
						} else {
							status.Receipt.DescriptorSHA256 = strings.Repeat("a", 64)
						}
					}
					if e == nil {
						e = fs.WriteMetadata(conn, status)
					}
					done <- e
				}))
				defer server.Close()
				c := openTest(t, server.URL, privateDir(t))
				defer c.Close()
				if e := c.Login(context.Background(), "test@example.test", "password"); e != nil {
					t.Fatal(e)
				}
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				var destination bytes.Buffer
				var final fs.Status
				var e error
				if action == "put" {
					if !bad {
						// Interrupt one upload before the clean round trip. Neither
						// endpoint may report a complete transfer, even though the
						// source returned every byte in the original descriptor.
						source := interruptedUpload{bytes.NewReader(data)}
						got, err := c.StreamFileTransfer(ctx, record.Command.ProjectID, record.Command.MachineID, record, source, nil)
						if err == nil || !strings.Contains(err.Error(), "inspect transfer status") || got.State != "" {
							t.Fatalf("interrupted upload: state=%q error=%v", got.State, err)
						}
						select {
						case peerErr := <-done:
							if peerErr != io.ErrUnexpectedEOF {
								t.Fatalf("receiver interruption: %v", peerErr)
							}
						case <-ctx.Done():
							t.Fatal("receiver did not join")
						}
					}
					final, e = c.StreamFileTransfer(ctx, record.Command.ProjectID, record.Command.MachineID, record, bytes.NewReader(data), nil)
				} else {
					final, e = c.StreamFileTransfer(ctx, record.Command.ProjectID, record.Command.MachineID, record, nil, &destination)
				}
				if bad == (e == nil) {
					t.Fatalf("bad=%v error=%v", bad, e)
				}
				if bad && (final.State != "" || final.Receipt != nil || !strings.Contains(e.Error(), "inspect transfer status")) {
					t.Fatalf("unverified result: state=%q receipt=%v error=%v", final.State, final.Receipt, e)
				}
				if !bad && action == "get" && !bytes.Equal(destination.Bytes(), data) {
					t.Fatal("download differs")
				}
				if e := <-done; e != nil {
					t.Fatal(e)
				}
			})
		}
	}
}

func TestFileTransferRejectsUnprovedTerminalPhase(t *testing.T) {
	r := streamRecord("put", []byte("x"))
	r.Phase = "committed"
	if validateTransfer(r, r.Command.ProjectID, r.Command.MachineID, r.ID) == nil {
		t.Fatal("unproved committed phase accepted")
	}
	r.Phase = "prepared"
	r.Descriptor = nil
	if validateTransfer(r, r.Command.ProjectID, r.Command.MachineID, r.ID) == nil {
		t.Fatal("missing descriptor accepted")
	}
}

func TestFileTransferNeverDispatchedCancellationHasNoGuestProof(t *testing.T) {
	r := FileTransfer{ID: strings.Repeat("a", 32), Input: FileTransferInput{Action: "get", Name: "sample", MaxBytes: 1}, Phase: "canceled"}
	if e := validateTransfer(r, "p", "m", r.ID); e != nil {
		t.Fatal(e)
	}
	prepared := streamRecord("get", nil)
	r.Command = prepared.Command
	if validateTransfer(r, r.Command.ProjectID, r.Command.MachineID, r.ID) == nil {
		t.Fatal("command-backed cancellation accepted without receipt")
	}
}

func TestFileTransferReleaseDescriptorAndLateCommitBinding(t *testing.T) {
	original := streamRecord("put", []byte("bytes"))
	dh, _ := original.Descriptor.SHA256()
	makeReceipt := func(state, hash string) *fs.Receipt {
		return &fs.Receipt{Version: 2, TransferID: original.ID, CommandSHA256: original.Descriptor.CommandSHA256, DescriptorSHA256: hash, State: state, CompletedAt: time.Now().UTC()}
	}
	for _, tc := range []struct {
		name, phase, state, hash string
		drop                     bool
		ok                       bool
	}{
		{"released-bound", "released", "released", dh, false, true},
		{"released-mismatch", "released", "released", strings.Repeat("f", 64), false, false},
		{"released-omitted-hash", "released", "released", "", false, false},
		{"released-no-descriptor", "released", "released", "", true, true},
		{"released-orphan-hash", "released", "released", dh, true, false},
		{"late-commit-draining", "releasing", "committed", dh, false, true},
		{"late-commit-mismatch", "releasing", "committed", strings.Repeat("f", 64), false, false},
		{"draining-not-released", "releasing", "released", dh, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := original
			r.Phase = tc.phase
			r.Receipt = makeReceipt(tc.state, tc.hash)
			if tc.drop {
				r.Descriptor = nil
			}
			e := validateTransfer(r, r.Command.ProjectID, r.Command.MachineID, r.ID)
			if (e == nil) != tc.ok {
				t.Fatalf("got %v want valid=%v", e, tc.ok)
			}
		})
	}
	r := FileTransfer{ID: "../unsafe", Input: FileTransferInput{Action: "get", Name: "sample", MaxBytes: 1}, Phase: "pending_discovery"}
	if validateTransfer(r, "p", "m", "") == nil {
		t.Fatal("unsafe identifier accepted")
	}
}

// shapebox and the user client repeat only idempotent transfer requests, and only
// when the control plane answers 503 node_relay_reconnecting, at most twice.
func TestFileTransferRetriesOnlyIdempotentRelayReconnects(t *testing.T) {
	previous := relayBackoff
	relayBackoff = time.Millisecond
	defer func() { relayBackoff = previous }()
	project, machine := strings.Repeat("a", 32), strings.Repeat("a", 32)
	record := streamRecord("put", []byte("data"))
	record.Phase = "allocated"
	calls := map[string]int{}
	failures := map[string]int{}
	code := "node_relay_reconnecting"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/login" {
			loginResponse(w)
			return
		}
		key := r.Method + " " + r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
		calls[key]++
		if failures[key] > 0 {
			failures[key]--
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(503)
			json.NewEncoder(w).Encode(map[string]string{"error": code})
			return
		}
		json.NewEncoder(w).Encode(record)
	}))
	defer server.Close()
	c := openTest(t, server.URL, privateDir(t))
	defer c.Close()
	if e := c.Login(context.Background(), "test@example.test", "password"); e != nil {
		t.Fatal(e)
	}
	failures["POST prepare"] = 2
	if _, e := c.FileTransferAction(context.Background(), project, machine, record.ID, "prepare"); e != nil || calls["POST prepare"] != 3 {
		t.Fatal("prepare not repeated after reconnect", e, calls)
	}
	failures["GET "+record.ID] = 1
	if _, e := c.FileTransferAction(context.Background(), project, machine, record.ID, ""); e != nil || calls["GET "+record.ID] != 2 {
		t.Fatal("status read not repeated", e, calls)
	}
	failures["POST prepare"] = 5
	calls["POST prepare"] = 0
	if _, e := c.FileTransferAction(context.Background(), project, machine, record.ID, "prepare"); e == nil || calls["POST prepare"] != 3 {
		t.Fatal("retries not bounded", calls)
	}
	for _, action := range []string{"commit", "release"} {
		failures["POST "+action] = 1
		if _, e := c.FileTransferAction(context.Background(), project, machine, record.ID, action); e == nil || calls["POST "+action] != 1 {
			t.Fatal("non-idempotent action repeated", action, calls)
		}
	}
	code = "file_stream_unavailable"
	failures["POST prepare"] = 1
	calls["POST prepare"] = 0
	if _, e := c.FileTransferAction(context.Background(), project, machine, record.ID, "prepare"); e == nil || calls["POST prepare"] != 1 {
		t.Fatal("other 503 repeated", calls)
	}
}
