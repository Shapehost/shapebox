package userclient

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func eventFixture(project, op string, revision int) string {
	kind := "operation.transitioned"
	if revision == 0 {
		kind = "operation.requested"
	}
	id := fmt.Sprintf("v1:%s:%s:%d", base64.RawURLEncoding.EncodeToString([]byte(project)), base64.RawURLEncoding.EncodeToString([]byte(op)), revision)
	return fmt.Sprintf("id: %s\nevent: operation\ndata: {\"operation_id\":%q,\"type\":%q,\"revision\":%d,\"created_at\":\"2026-11-11T00:00:00Z\"}\n\n", id, op, kind, revision)
}
func TestOperationEventParserScopedContiguousBounded(t *testing.T) {
	for _, tc := range []struct {
		name, input string
		bad         bool
		count       int
	}{
		{"ordered", eventFixture("p", "op", 0) + eventFixture("p", "op", 1), false, 2},
		{"duplicate", eventFixture("p", "op", 0) + eventFixture("p", "op", 0), false, 1},
		{"scope", eventFixture("other", "op", 0), true, 0},
		{"gap", eventFixture("p", "op", 1), true, 0},
		{"backward", eventFixture("p", "op", 0) + eventFixture("p", "op", 1) + eventFixture("p", "op", 0), true, 2},
		{"large", ":" + strings.Repeat("x", 2100) + "\n\n", true, 0},
		{"manycomments", strings.Repeat(":"+strings.Repeat("x", 200)+"\n", 11) + "\n", true, 0},
		{"unknown", "event: unexpected\n\n", true, 0},
		{"partial", strings.TrimSuffix(eventFixture("p", "op", 0), "\n"), false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cursor := ""
			revision := int64(-1)
			count := 0
			_, e := readOperationEvents(strings.NewReader(tc.input), "p", "op", &cursor, &revision, func() (bool, error) { count++; return false, nil })
			if (e != nil) != tc.bad || count != tc.count {
				t.Fatalf("error=%v refreshes=%d", e, count)
			}
		})
	}
}
func TestOperationEventCursorAdvancesOnlyAfterSnapshot(t *testing.T) {
	cursor := ""
	revision := int64(-1)
	failure := errors.New("snapshot failed")
	_, e := readOperationEvents(strings.NewReader(eventFixture("p", "op", 0)), "p", "op", &cursor, &revision, func() (bool, error) { return false, failure })
	if !errors.Is(e, failure) || cursor != "" || revision != -1 {
		t.Fatal("cursor advanced before refresh", e)
	}
}
func TestWatchReconnectsWithCursorAndFreshSnapshot(t *testing.T) {
	streams, gets := 0, 0
	state := "running"
	var cursors []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/login" {
			loginResponse(w)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/events") {
			if r.Header.Get("Origin") == "" || r.Header.Get("Cookie") == "" {
				t.Error("stream missing authenticated origin")
			}
			streams++
			cursors = append(cursors, r.Header.Get("Last-Event-ID"))
			w.Header().Set("Content-Type", "text/event-stream")
			if streams == 1 {
				fmt.Fprint(w, eventFixture("p", "op", 0))
				return
			}
			state = "succeeded"
			fmt.Fprint(w, eventFixture("p", "op", 1))
			return
		}
		gets++
		json.NewEncoder(w).Encode(map[string]string{"Status": state})
	}))
	defer server.Close()
	c := openTest(t, server.URL, privateDir(t))
	defer c.Close()
	if e := c.Login(context.Background(), "x@y.z", "pw"); e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	emits := 0
	if e := c.Watch(ctx, "p", "op", time.Second, func(json.RawMessage) error { emits++; return nil }); e != nil {
		t.Fatal(e)
	}
	if streams != 2 || len(cursors) != 2 || cursors[0] != "" || !strings.HasSuffix(cursors[1], ":0") || gets != 4 || emits != 4 {
		t.Fatalf("streams=%d cursors=%v gets=%d emits=%d", streams, cursors, gets, emits)
	}
}
func TestWatchHistoryFailureDoesNotResetCursor(t *testing.T) {
	streams := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/login" {
			loginResponse(w)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/events") {
			streams++
			w.WriteHeader(409)
			fmt.Fprint(w, `{"error":"event_history_unavailable"}`)
			return
		}
		fmt.Fprint(w, `{"Status":"pending"}`)
	}))
	defer server.Close()
	c := openTest(t, server.URL, privateDir(t))
	defer c.Close()
	c.Login(context.Background(), "x@y.z", "pw")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	e := c.Watch(ctx, "p", "op", time.Second, func(json.RawMessage) error { return nil })
	var api *APIError
	if !errors.As(e, &api) || api.Status != 409 || streams != 1 {
		t.Fatal("history failure retried or hidden", e, streams)
	}
}
func TestWatchCancellationClosesLiveStream(t *testing.T) {
	entered := make(chan struct{})
	closed := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/login" {
			loginResponse(w)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/events") {
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprint(w, ": heartbeat\n\n")
			w.(http.Flusher).Flush()
			close(entered)
			<-r.Context().Done()
			close(closed)
			return
		}
		fmt.Fprint(w, `{"Status":"pending"}`)
	}))
	defer server.Close()
	c := openTest(t, server.URL, privateDir(t))
	defer c.Close()
	c.Login(context.Background(), "x@y.z", "pw")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- c.Watch(ctx, "p", "op", time.Second, func(json.RawMessage) error { return nil }) }()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("stream not connected")
	}
	cancel()
	if e := <-done; !errors.Is(e, context.Canceled) {
		t.Fatal(e)
	}
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("stream remained open")
	}
}

func TestWatchStreamAuthorizationLossClearsSession(t *testing.T) {
	for _, status := range []int{401, 403} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/v1/login" {
					loginResponse(w)
					return
				}
				if strings.HasSuffix(r.URL.Path, "/events") {
					w.WriteHeader(status)
					fmt.Fprint(w, `{"error":"unauthorized"}`)
					return
				}
				fmt.Fprint(w, `{"Status":"running"}`)
			}))
			defer server.Close()
			c := openTest(t, server.URL, privateDir(t))
			defer c.Close()
			c.Login(context.Background(), "x@y.z", "pw")
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			e := c.Watch(ctx, "p", "op", time.Second, func(json.RawMessage) error { return nil })
			var api *APIError
			if !errors.As(e, &api) || api.Status != status {
				t.Fatal(e)
			}
			if (c.session.Cookie == "") != (status == 401) {
				t.Fatal("session invalidation does not match auth failure")
			}
		})
	}
}
func TestWatchImmediateEOFHasBoundedReconnectDelay(t *testing.T) {
	streams := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/login" {
			loginResponse(w)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/events") {
			streams++
			w.Header().Set("Content-Type", "text/event-stream")
			return
		}
		fmt.Fprint(w, `{"Status":"running"}`)
	}))
	defer server.Close()
	c := openTest(t, server.URL, privateDir(t))
	defer c.Close()
	c.Login(context.Background(), "x@y.z", "pw")
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	e := c.Watch(ctx, "p", "op", time.Second, func(json.RawMessage) error { return nil })
	if !errors.Is(e, context.DeadlineExceeded) || streams != 1 {
		t.Fatal("unpaced reconnect", e, streams)
	}
}

func TestWatchSnapshotTransientFailureRetainsUnconsumedCursor(t *testing.T) {
	gets, streams := 0, 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/login" {
			loginResponse(w)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/events") {
			streams++
			if r.Header.Get("Last-Event-ID") != "" {
				t.Error("unconsumed cursor advanced")
			}
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprint(w, eventFixture("p", "op", 0))
			return
		}
		gets++
		if gets == 2 {
			conn, _, e := w.(http.Hijacker).Hijack()
			if e == nil {
				conn.Close()
			}
			return
		}
		if gets == 3 {
			w.WriteHeader(503)
			fmt.Fprint(w, `{"error":"unavailable"}`)
			return
		}
		state := "running"
		if gets == 4 {
			state = "succeeded"
		}
		json.NewEncoder(w).Encode(map[string]string{"Status": state})
	}))
	defer server.Close()
	c := openTest(t, server.URL, privateDir(t))
	defer c.Close()
	c.Login(context.Background(), "x@y.z", "pw")
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	emits := 0
	if e := c.Watch(ctx, "p", "op", time.Second, func(json.RawMessage) error { emits++; return nil }); e != nil {
		t.Fatal(e)
	}
	if gets != 4 || streams != 1 || emits != 2 {
		t.Fatal("snapshot retry not bounded to unconsumed event", gets, streams, emits)
	}
}
