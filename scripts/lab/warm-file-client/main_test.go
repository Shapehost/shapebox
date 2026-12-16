package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/shapehost/shapebox/internal/filestreamrelay"
	fs "github.com/shapehost/shapebox/internal/guestfilestream"
	"github.com/shapehost/shapebox/internal/userclient"
)

func TestPartialFrameHasNoTerminal(t *testing.T) {
	frame := partialFrame()
	if len(frame) != 12+65536 || binary.BigEndian.Uint64(frame[:8]) != 0 || binary.BigEndian.Uint32(frame[8:12]) != 65536 || !bytes.Equal(frame[12:], bytes.Repeat([]byte{'A'}, 65536)) {
		t.Fatal("partial frame differs")
	}
	if len(frame)-12 >= declaredBytes {
		t.Fatal("partial unexpectedly complete")
	}
}
func socketPair(t *testing.T) (context.Context, *websocket.Conn, *websocket.Conn) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	t.Cleanup(cancel)
	accepted := make(chan *websocket.Conn, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, e := websocket.Accept(w, r, nil)
		if e != nil {
			return
		}
		accepted <- c
		<-ctx.Done()
		c.CloseNow()
	}))
	t.Cleanup(server.Close)
	client, _, e := websocket.Dial(ctx, "ws"+strings.TrimPrefix(server.URL, "http"), nil)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { client.CloseNow() })
	peer := <-accepted
	t.Cleanup(func() { peer.CloseNow() })
	return ctx, client, peer
}
func TestHoldRemoteClosureJoinsAndNeverReleases(t *testing.T) {
	ctx, client, peer := socketPair(t)
	input, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	var output bytes.Buffer
	done := make(chan error, 1)
	go func() {
		done <- hold(ctx, client, time.Now(), input, json.NewEncoder(&output), userclient.FileTransfer{ID: strings.Repeat("1", 32)}, "", func(string) (userclient.FileTransfer, error) { return userclient.FileTransfer{}, invalid })
	}()
	peer.CloseNow()
	select {
	case e := <-done:
		if e != nil {
			t.Fatal(e)
		}
	case <-ctx.Done():
		t.Fatal("hold failed to join")
	}
	var event struct {
		Event    string
		Remote   bool
		Terminal bool      `json:"terminal_status_received"`
		Opened   time.Time `json:"opened_at"`
		Closed   time.Time `json:"closed_at"`
		Elapsed  int64     `json:"elapsed_ms"`
		Timeout  bool      `json:"client_timeout"`
	}
	if json.Unmarshal(output.Bytes(), &event) != nil || event.Event != "stream_closed" || !event.Remote || event.Terminal || event.Timeout || event.Opened.IsZero() || event.Closed.Before(event.Opened) || event.Elapsed < 0 || event.Closed.Sub(event.Opened) > time.Second {
		t.Fatal(output.String())
	}
}
func TestHoldOldReplayPreservesSuccessorUntilExplicitCancel(t *testing.T) {
	ctx, client, peer := socketPair(t)
	input, commands := io.Pipe()
	defer commands.Close()
	output, events := io.Pipe()
	defer output.Close()
	defer events.Close()
	id, old := strings.Repeat("1", 32), strings.Repeat("2", 32)
	calls := make(chan string, 2)
	done := make(chan error, 1)
	go func() {
		done <- hold(ctx, client, time.Now(), input, json.NewEncoder(events), userclient.FileTransfer{ID: id}, old, func(which string) (userclient.FileTransfer, error) {
			calls <- which
			return userclient.FileTransfer{ID: which, Phase: "released"}, nil
		})
	}()
	if _, e := io.WriteString(commands, "replay\n"); e != nil {
		t.Fatal(e)
	}
	var event struct {
		Event    string
		Transfer userclient.FileTransfer
	}
	decoder := json.NewDecoder(output)
	if e := decoder.Decode(&event); e != nil || event.Event != "release_replayed" || event.Transfer.ID != old {
		t.Fatal("replay", e)
	}
	if got := <-calls; got != old {
		t.Fatal(got)
	}
	// A real ping roundtrip requires the client's outstanding read to remain
	// active. A cleanup implementation that closes the successor cannot pass.
	peer.CloseRead(ctx)
	pingCtx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	if e := peer.Ping(pingCtx); e != nil {
		t.Fatal("old release closed successor", e)
	}
	if _, e := io.WriteString(commands, "cancel\n"); e != nil {
		t.Fatal(e)
	}
	if e := decoder.Decode(&event); e != nil || event.Event != "released" || event.Transfer.ID != id {
		t.Fatal("cancel", e)
	}
	if got := <-calls; got != id {
		t.Fatal(got)
	}
	select {
	case e := <-done:
		if e != nil {
			t.Fatal(e)
		}
	case <-ctx.Done():
		t.Fatal("cancel did not join")
	}
}
func TestHoldPartialReleaseChecksOriginalAllocation(t *testing.T) {
	for _, change := range []string{"none", "command", "input", "id"} {
		t.Run(change, func(t *testing.T) {
			ctx, client, _ := socketPair(t)
			id := strings.Repeat("a", 32)
			cmd := fs.Command{TransferID: id, Action: "put", Name: "sample"}
			allocation := userclient.FileTransfer{ID: id, Input: userclient.FileTransferInput{Action: "put", Name: cmd.Name},
				Phase: "allocated", Command: &cmd, Descriptor: &fs.Descriptor{TransferID: id}}
			var out bytes.Buffer
			err := hold(ctx, client, time.Now(), io.NopCloser(strings.NewReader("cancel\n")), json.NewEncoder(&out), allocation, "", func(which string) (userclient.FileTransfer, error) {
				released := allocation
				released.Phase = "released"
				released.Descriptor = nil
				next := cmd
				released.Command = &next
				switch change {
				case "command":
					next.MachineGeneration++
				case "input":
					released.Input.Name = "other"
				case "id":
					released.ID = strings.Repeat("b", 32)
				}
				return released, nil
			})
			if change == "none" {
				if err != nil || !strings.Contains(out.String(), `"event":"released"`) {
					t.Fatal("descriptor-free release rejected", err)
				}
			} else if err == nil || out.Len() != 0 {
				t.Fatal("changed release accepted")
			}
		})
	}
}

func TestHoldTimeoutIsNotRemoteClosure(t *testing.T) {
	_, client, _ := socketPair(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	input, w := io.Pipe()
	defer w.Close()
	var output bytes.Buffer
	if e := hold(ctx, client, time.Now(), input, json.NewEncoder(&output), userclient.FileTransfer{}, "", nil); e == nil || output.Len() != 0 {
		t.Fatal("timeout credited as remote close")
	}
}
func TestControlsRejectUnboundedOrUnknownInput(t *testing.T) {
	for _, s := range []string{"release anything\n", strings.Repeat("x", 100)} {
		out := make(chan string, 3)
		done := make(chan struct{})
		readControls(strings.NewReader(s), out, done)
		if <-out != "invalid" {
			t.Fatal("invalid command accepted")
		}
	}
}

func TestReleaseRetriesOnlyExplicitConflict(t *testing.T) {
	calls := 0
	got, err := retryRelease(context.Background(), func(context.Context) (userclient.FileTransfer, error) {
		calls++
		if calls == 1 {
			return userclient.FileTransfer{}, &userclient.APIError{Status: 409, Code: "conflict"}
		}
		return userclient.FileTransfer{ID: "exact", Phase: "released"}, nil
	})
	if err != nil || got.ID != "exact" || calls != 2 {
		t.Fatal("conflict retry", calls, err)
	}
	calls = 0
	_, err = retryRelease(context.Background(), func(context.Context) (userclient.FileTransfer, error) {
		calls++
		return userclient.FileTransfer{}, io.ErrUnexpectedEOF
	})
	if err == nil || calls != 1 {
		t.Fatal("ambiguous response retried", calls)
	}
}
func TestReleaseConflictRetriesRespectDeadline(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	calls := 0
	start := time.Now()
	_, err := retryRelease(ctx, func(context.Context) (userclient.FileTransfer, error) {
		calls++
		return userclient.FileTransfer{}, &userclient.APIError{Status: 409, Code: "conflict"}
	})
	if err == nil || calls != 1 || time.Since(start) > time.Second {
		t.Fatal("release retry exceeded deadline", calls, err)
	}
}

func TestPartialUploadThroughProductionBoundedStream(t *testing.T) {
	for _, fragmented := range []bool{false, true} {
		name := "oversized_single_message_rejected"
		if fragmented {
			name = "fragmented_file_chunk_preserved"
		}
		t.Run(name, func(t *testing.T) {
			ctx, client, peer := socketPair(t)
			stream := filestreamrelay.Stream(ctx, peer)
			defer stream.Close()
			readDone := make(chan error, 1)
			got := make([]byte, len(partialFrame()))
			go func() { _, err := io.ReadFull(stream, got); readDone <- err }()
			if fragmented {
				if err := sendPartial(ctx, client); err != nil {
					t.Fatal(err)
				}
			} else {
				_ = client.Write(ctx, websocket.MessageBinary, partialFrame())
			}
			select {
			case err := <-readDone:
				if fragmented {
					if err != nil || !bytes.Equal(got, partialFrame()) {
						t.Fatal("fragmented file bytes changed", err)
					}
				} else if err == nil {
					t.Fatal("oversized original message unexpectedly accepted")
				}
			case <-ctx.Done():
				t.Fatal("bounded adapter failed to resolve")
			}
		})
	}
}

func TestInheritedStdinRemoteClosureExitsWithParentWriterOpen(t *testing.T) {
	const childFlag = "SHAPEBOX_WARM_FILE_STDIN_TEST_CHILD"
	if os.Getenv(childFlag) == "1" {
		ctx, client, peer := socketPair(t)
		input, err := pollableControlInput(os.Stdin)
		if err != nil {
			t.Fatal(err)
		}
		defer input.Close()
		go func() { time.Sleep(50 * time.Millisecond); peer.CloseNow() }()
		if err = hold(ctx, client, time.Now(), input, json.NewEncoder(os.Stdout), userclient.FileTransfer{ID: strings.Repeat("1", 32)}, "", nil); err != nil {
			t.Fatal(err)
		}
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestInheritedStdinRemoteClosureExitsWithParentWriterOpen$")
	command.Env = append(os.Environ(), childFlag+"=1")
	input, err := command.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer input.Close() // Intentionally remains open until AFTER child Wait.
	var output bytes.Buffer
	command.Stdout = &output
	command.Stderr = &output
	if err = command.Start(); err != nil {
		t.Fatal(err)
	}
	if err = command.Wait(); err != nil {
		t.Fatalf("child did not exit with parent writer open: %v: %s", err, output.String())
	}
	if !strings.Contains(output.String(), `"event":"stream_closed"`) {
		t.Fatal("remote closure not reached", output.String())
	}
}
