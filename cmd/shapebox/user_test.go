package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestUserCLIRejectsPasswordArgumentsWithoutEcho(t *testing.T) {
	var out bytes.Buffer
	e := userCommandInput([]string{"login", "--password", "super-secret"}, strings.NewReader(""), &out)
	if e == nil || strings.Contains(e.Error(), "super-secret") || strings.Contains(out.String(), "super-secret") {
		t.Fatal("password argument accepted or exposed")
	}
}
func TestUserCLIRequiresRedirectedPasswordFlag(t *testing.T) {
	var out bytes.Buffer
	if e := userCommandInput([]string{"login", "--email", "a@example.test"}, strings.NewReader("secret"), &out); e == nil {
		t.Fatal("password input not explicit")
	}
}
func TestUserCLIRejectsUnboundedWatch(t *testing.T) {
	var out bytes.Buffer
	if e := userCommandInput([]string{"watch", "--timeout", "0"}, strings.NewReader(""), &out); e == nil {
		t.Fatal("unbounded watch accepted")
	}
}

func TestPasswordPipeReadRespectsDeadline(t *testing.T) {
	reader, writer := io.Pipe()
	defer writer.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, e := readPassword(ctx, reader); e == nil {
		t.Fatal("blocked password input ignored deadline")
	}
}

func TestUserResultPreservesCheckpointNumbers(t *testing.T) {
	var out bytes.Buffer
	const raw = `{"resume_command":{"generation":9007199254740993,"inode":18446744073709551615}}`
	if err := printUserResult(&out, []byte(raw)); err != nil {
		t.Fatal(err)
	}
	if strings.Join(strings.Fields(out.String()), "") != raw {
		t.Fatalf("checkpoint integers changed: %s", out.String())
	}
	for _, bad := range []string{"", raw + " {}", raw + " garbage", "{", "null false"} {
		out.Reset()
		if err := printUserResult(&out, []byte(bad)); err == nil || out.Len() != 0 {
			t.Fatalf("invalid result was printed: %q", out.String())
		}
	}
}

func watchTestArgs(t *testing.T, origin string) []string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	common := []string{"--origin", origin, "--dev-loopback", "--state-dir", dir}
	login := append([]string{"login", "--email", "operator@example.test", "--password-stdin"}, common...)
	if err = userCommandInput(login, strings.NewReader("password\n"), io.Discard); err != nil {
		t.Fatal(err)
	}
	return append([]string{"watch", "--project", "p", "--operation", "op", "--timeout", "6s", "--interval", "1s"}, common...)
}

type shortWatchOutput struct {
	writes int
	err    error
}

func (w *shortWatchOutput) Write(p []byte) (int, error) {
	w.writes++
	if w.writes == 2 {
		return len(p) / 2, w.err
	}
	return len(p), nil
}

func TestUserWatchRecoversAfterShortTerminalOutput(t *testing.T) {
	t.Run("broken_pipe", func(t *testing.T) { checkWatchOutputRecovery(t, io.ErrClosedPipe, io.ErrClosedPipe) })
	t.Run("silent_short_write", func(t *testing.T) { checkWatchOutputRecovery(t, nil, io.ErrShortWrite) })
}

func checkWatchOutputRecovery(t *testing.T, writeErr, want error) {
	const path = "/v1/projects/p/operations/op"
	var streams, reads atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/login":
			http.SetCookie(w, &http.Cookie{Name: "shapebox-dev", Value: "session", Path: "/", HttpOnly: true})
			json.NewEncoder(w).Encode(map[string]any{"user": map[string]string{"id": "operator"}, "csrf": "csrf", "expires_at": time.Now().Add(time.Hour)})
		case path:
			reads.Add(1)
			if streams.Load() == 0 {
				io.WriteString(w, `{"ProjectID":"p","ID":"op","Status":"pending","Revision":0}`)
			} else {
				io.WriteString(w, `{"ProjectID":"p","ID":"op","Status":"succeeded","Revision":1}`)
			}
		case path + "/events":
			streams.Add(1)
			w.Header().Set("Content-Type", "text/event-stream")
			io.WriteString(w, "id: v1:cA:b3A:0\nevent: operation\ndata: {\"operation_id\":\"op\",\"type\":\"operation.requested\",\"revision\":0,\"created_at\":\"2026-12-14T00:00:00Z\"}\n\n")
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	args := watchTestArgs(t, server.URL)
	short := shortWatchOutput{err: writeErr}
	if err := userCommandInput(args, strings.NewReader(""), &short); err != want || short.writes != 2 {
		t.Fatalf("truncated terminal output: writes=%d error=%v", short.writes, err)
	}
	// A new invocation must recover the terminal snapshot by GET alone.
	var out bytes.Buffer
	if err := userCommandInput(args, strings.NewReader(""), &out); err != nil {
		t.Fatal(err)
	}
	var op struct {
		Status   string
		Revision int
	}
	if json.Unmarshal(out.Bytes(), &op) != nil || op.Status != "succeeded" || op.Revision != 1 || reads.Load() != 3 || streams.Load() != 1 {
		t.Fatal("expected one recovered terminal snapshot without another stream")
	}
}

// A pending operation may be canceled by the server while the watch is
// reconnecting. This is a terminal result, distinct from canceling the client.
func TestUserWatchCanceledOperationAfterReconnect(t *testing.T) {
	const path = "/v1/projects/p/operations/op"
	const cursor = "v1:cA:b3A:"
	var streams atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/login":
			http.SetCookie(w, &http.Cookie{Name: "shapebox-dev", Value: "session", Path: "/", HttpOnly: true})
			json.NewEncoder(w).Encode(map[string]any{"user": map[string]string{"id": "operator"}, "csrf": "csrf", "expires_at": time.Now().Add(time.Hour)})
		case path + "/events":
			w.Header().Set("Content-Type", "text/event-stream")
			lastID := r.Header.Get("Last-Event-ID")
			switch streams.Add(1) {
			case 1:
				if lastID != "" {
					t.Error("unexpected initial cursor")
				}
				fmt.Fprintf(w, "id: %s0\nevent: operation\ndata: {\"operation_id\":\"op\",\"type\":\"operation.requested\",\"revision\":0,\"created_at\":\"2026-12-14T00:00:00Z\"}\n\n", cursor)
			case 2:
				if lastID != cursor+"0" {
					t.Error("lost reconnect cursor")
				}
				fmt.Fprintf(w, "id: %s1\nevent: operation\ndata: {\"operation_id\":\"op\",\"type\":\"operation.transitioned\",\"revision\":1,\"created_at\":\"2026-12-14T00:00:01Z\"}\n\n", cursor)
				// Keep the stream open. Only consumption of revision one
				// should trigger the final GET, not a fallback read at EOF.
				w.(http.Flusher).Flush()
				select {
				case <-r.Context().Done():
				case <-time.After(5 * time.Second):
					t.Error("watch did not close the resumed stream")
				}
			default:
				t.Error("watch reopened after terminal cancellation")
				w.WriteHeader(http.StatusBadRequest)
			}
		case path:
			if streams.Load() == 2 {
				io.WriteString(w, `{"ProjectID":"p","ID":"op","Status":"canceled","Revision":1}`)
			} else {
				io.WriteString(w, `{"ProjectID":"p","ID":"op","Status":"pending","Revision":0}`)
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	var out, diagnostic bytes.Buffer
	args := watchTestArgs(t, server.URL)
	err := userCommandInput(args, strings.NewReader(""), &out)
	if err == nil || commandFailure(err, &diagnostic) != 1 || strings.TrimSpace(diagnostic.String()) != "operation ended: canceled" || streams.Load() != 2 {
		t.Fatal("expected canceled terminal status", err, streams.Load())
	}
	decoder := json.NewDecoder(&out)
	// Initial read, revision zero, disconnect refresh and final notification.
	for _, want := range []struct {
		status   string
		revision int
	}{
		{"pending", 0}, {"pending", 0}, {"pending", 0}, {"canceled", 1},
	} {
		var row struct {
			Status   string
			Revision *int
		}
		if err := decoder.Decode(&row); err != nil || row.Status != want.status || row.Revision == nil || *row.Revision != want.revision {
			t.Fatal("unexpected operation snapshot", want, row, err)
		}
	}
	if decoder.Decode(new(any)) != io.EOF {
		t.Fatal("extra output after cancellation")
	}
}
