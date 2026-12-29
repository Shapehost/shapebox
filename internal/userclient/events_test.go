package userclient

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"testing/iotest"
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
			_, e := readOperationEvents(strings.NewReader(tc.input), "p", "op", &cursor, &revision, func(int64) (bool, error) { count++; return false, nil })
			if (e != nil) != tc.bad || count != tc.count {
				t.Fatalf("error=%v refreshes=%d", e, count)
			}
		})
	}
}
func TestOperationEventEveryTruncationReplays(t *testing.T) {
	first, next := eventFixture("p", "op", 0), eventFixture("p", "op", 1)
	for _, ending := range []error{nil, io.ErrUnexpectedEOF} {
		for cut := 0; cut < len(next); cut++ {
			var body io.Reader = strings.NewReader(first + next[:cut])
			if ending != nil {
				body = io.MultiReader(body, iotest.ErrReader(ending))
			}
			cursor, revision, calls := "", int64(-1), 0
			refresh := func(rev int64) (bool, error) {
				if rev != int64(calls) {
					t.Fatalf("cut %d: unexpected refresh %d", cut, rev)
				}
				calls++
				return false, nil
			}
			done, err := readOperationEvents(body, "p", "op", &cursor, &revision, refresh)
			var want error
			if ending != nil {
				want = errEventTransport
			}
			if done || err != want || calls != 1 || revision != 0 || cursor != "v1:cA:b3A:0" {
				t.Fatalf("cut %d ending %v: cursor=%q revision=%d refreshes=%d done=%v err=%v", cut, ending, cursor, revision, calls, done, err)
			}
			done, err = readOperationEvents(strings.NewReader(next), "p", "op", &cursor, &revision, refresh)
			if done || err != nil || calls != 2 || revision != 1 || cursor != "v1:cA:b3A:1" {
				t.Fatalf("cut %d ending %v: replay cursor=%q revision=%d refreshes=%d done=%v err=%v", cut, ending, cursor, revision, calls, done, err)
			}
		}
	}
}

func TestOperationEventMalformedCompletedLinesAndOversizeTail(t *testing.T) {
	for _, tail := range []string{"id\n", "event\r\n", "unknown: value\n", "id: one\nid: two\n", strings.Repeat("x", 2049), ": comment\n" + strings.Repeat("x", 2040)} {
		cursor, revision := "", int64(-1)
		_, err := readOperationEvents(strings.NewReader(tail), "p", "op", &cursor, &revision, func(int64) (bool, error) {
			t.Fatal("unexpected refresh")
			return false, nil
		})
		if err == nil || errors.Is(err, errEventTransport) || cursor != "" || revision != -1 {
			t.Fatalf("invalid tail of length %d accepted: %v", len(tail), err)
		}
	}
}

func TestOperationEventWireSizeAcrossReconnect(t *testing.T) {
	first := eventFixture("p", "op", 0)
	second := strings.ReplaceAll(eventFixture("p", "op", 1), "\n", "\r\n")
	// Count both bytes of every CRLF, including the final blank line.
	padded := ":" + strings.Repeat("x", 2048-len(second)-3) + "\r\n" + second
	for _, tc := range []struct {
		name, tail string
		invalid    bool
	}{
		{"oversize CRLF frame", ":" + padded, true},
		{"unfinished line at bound", ":" + strings.Repeat("x", 2047), false},
		{"unfinished line above bound", ":" + strings.Repeat("x", 2048), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cursor, revision, calls := "", int64(-1), 0
			refresh := func(int64) (bool, error) { calls++; return false, nil }
			_, err := readOperationEvents(strings.NewReader(first+tc.tail), "p", "op", &cursor, &revision, refresh)
			if (err != nil) != tc.invalid || errors.Is(err, errEventTransport) || cursor != "v1:cA:b3A:0" || revision != 0 || calls != 1 {
				t.Fatalf("tail bytes=%d cursor=%q revision=%d refreshes=%d err=%v", len(tc.tail), cursor, revision, calls, err)
			}
			_, err = readOperationEvents(strings.NewReader(padded), "p", "op", &cursor, &revision, refresh)
			if err != nil || cursor != "v1:cA:b3A:1" || revision != 1 || calls != 2 {
				t.Fatalf("exact fit replay: cursor=%q revision=%d refreshes=%d err=%v", cursor, revision, calls, err)
			}
		})
	}
}

func TestOperationEventCursorAdvancesOnlyAfterSnapshot(t *testing.T) {
	cursor := ""
	revision := int64(-1)
	failure := errors.New("snapshot failed")
	_, e := readOperationEvents(strings.NewReader(eventFixture("p", "op", 0)), "p", "op", &cursor, &revision, func(int64) (bool, error) { return false, failure })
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
		revision := 2
		if state == "succeeded" {
			revision++
		}
		json.NewEncoder(w).Encode(map[string]any{"ProjectID": "p", "ID": "op", "Status": state, "Revision": revision})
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
		fmt.Fprint(w, `{"ProjectID":"p","ID":"op","Status":"pending"}`)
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
		fmt.Fprint(w, `{"ProjectID":"p","ID":"op","Status":"pending"}`)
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
				fmt.Fprint(w, `{"ProjectID":"p","ID":"op","Status":"running"}`)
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
		fmt.Fprint(w, `{"ProjectID":"p","ID":"op","Status":"running"}`)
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
		json.NewEncoder(w).Encode(map[string]string{"ProjectID": "p", "ID": "op", "Status": state})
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

func TestOperationReadsPreserveCaseSensitiveState(t *testing.T) {
	const response = `{"ProjectID":"p","ID":"op","Status":"succeeded","Revision":2,"DesiredState":{"labels":{"Team":"a","team":"b"}},"ObservedState":[{"Count":9007199254740993,"count":1}]}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/login" {
			loginResponse(w)
			return
		}
		fmt.Fprint(w, response)
	}))
	defer server.Close()
	c := openTest(t, server.URL, privateDir(t))
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := c.Login(ctx, "x@y.z", "pw"); err != nil {
		t.Fatal(err)
	}
	if got, err := c.Get(ctx, "p", "operation", "op"); err != nil || string(got) != response {
		t.Fatal("operation state changed", err)
	}
	var snapshots []string
	err := c.Watch(ctx, "p", "op", time.Second, func(raw json.RawMessage) error {
		snapshots = append(snapshots, string(raw))
		return nil
	})
	if err != nil || len(snapshots) != 1 || snapshots[0] != response {
		t.Fatal("watch state changed", err)
	}
}

func TestOperationWatchRejectsMismatchedSnapshot(t *testing.T) {
	for _, reply := range []string{
		`{"ProjectID":"p","project_id":"other","ID":"op","Status":"succeeded"}`,
		`{"ProjectID":"p","ID":"op"}`,
		`{"ProjectID":"p","ID":"op","Status":null}`,
		`{"ProjectID":"p","ID":"op","Status":"finished"}`,
		`{"ProjectID":"p","ID":"op","Status":"succeeded","Revision":null}`,
		`{"ProjectID":"p","ID":"op","Status":"succeeded","revision":null}`,
		`{"ProjectID":"p","ID":"op","Status":"succeeded","Revision":-1}`,
		`{"ProjectID":"p","ID":"op","Status":"succeeded","Revision":1.5}`,
		`{"ProjectID":"p","ID":"op","Status":"succeeded","Revision":9223372036854775808}`,
		`{"ProjectID":"other","ID":"op","Status":"succeeded"}`,
		`{"ProjectID":"p","ID":"other","Status":"succeeded"}`,
		`{"Status":"succeeded"}`,
		`{"ProjectID":"other","ProjectID":"p","ID":"op","Status":"succeeded"}`,
		`{"ProjectID":"p","ID":"wrong","id":"op","Status":"succeeded"}`,
		`{"ProjectID":"p","ID":"op","Status":"failed","\u0053tatus":"succeeded"}`,
		`{"ProjectID":"p","ID":"op","Status":"succeeded","Revision":1,"revision":2}`,
		`{"ProjectID":"p","ID":"op","Status":"succeeded","DesiredState":[{"Team":1,"\u0054eam":2}]}`,
	} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/v1/login" {
				loginResponse(w)
				return
			}
			fmt.Fprint(w, reply)
		}))
		defer server.Close()
		c := openTest(t, server.URL, privateDir(t))
		defer c.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := c.Login(ctx, "x@y.z", "pw"); err != nil {
			t.Fatal(err)
		}
		if got, err := c.Get(ctx, "p", "operation", "op"); err == nil || got != nil {
			t.Fatal("mismatched or ambiguous operation returned")
		}
		if err := c.Watch(ctx, "p", "op", time.Second, func(json.RawMessage) error { t.Fatal("mismatched or ambiguous operation emitted"); return nil }); err == nil || ctx.Err() != nil {
			t.Fatal("watch failed to reject snapshot", err)
		}
	}
}

func TestWatchRejectsStaleSnapshotAfterDisconnect(t *testing.T) {
	for name, fields := range map[string]string{
		"older":                        `"Revision":1`,
		"same revision changed status": `"Revision":2`,
		"missing":                      `"Action":"machine.stop"`,
		"negative":                     `"Revision":-1`,
	} {
		t.Run(name, func(t *testing.T) {
			var disconnected atomic.Bool
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/v1/login":
					loginResponse(w)
				case "/v1/projects/p/operations/op/events":
					disconnected.Store(true)
					w.Header().Set("Content-Type", "text/event-stream")
					fmt.Fprint(w, strings.TrimSuffix(eventFixture("p", "op", 0), "\n"))
				case "/v1/projects/p/operations/op":
					if disconnected.Load() {
						fmt.Fprintf(w, `{"ProjectID":"p","ID":"op","Status":"succeeded",%s}`, fields)
						return
					}
					fmt.Fprint(w, `{"ProjectID":"p","ID":"op","Status":"running","Revision":2}`)
				default:
					t.Errorf("unexpected path %s", r.URL.Path)
					w.WriteHeader(404)
				}
			}))
			defer server.Close()
			c := openTest(t, server.URL, privateDir(t))
			defer c.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if err := c.Login(ctx, "x@y.z", "pw"); err != nil {
				t.Fatal(err)
			}
			var emits int
			err := c.Watch(ctx, "p", "op", time.Second, func(json.RawMessage) error { emits++; return nil })
			if err == nil || !strings.Contains(err.Error(), "revision") || emits != 1 {
				t.Fatalf("unverified completion: emitted=%d err=%v", emits, err)
			}
		})
	}
}

func TestOperationEventMalformedFrameKeepsLastVerifiedCursor(t *testing.T) {
	first := eventFixture("p", "op", 0)
	second := eventFixture("p", "op", 1)
	for _, tc := range []struct{ name, previous, invalid string }{
		{"missing zero revision", "", strings.Replace(first, `"revision":0,`, "", 1)},
		{"null zero revision", "", strings.Replace(first, `"revision":0`, `"revision":null`, 1)},
		{"extra field", first, strings.Replace(second, `"revision":1`, `"revision":1,"status":"succeeded"`, 1)},
		{"case variant", first, strings.Replace(second, `"revision":1`, `"Revision":1`, 1)},
		{"duplicate revision", first, strings.Replace(second, `"revision":1`, `"revision":0,"revision":1`, 1)},
		{"empty repeated id", first, "id:\n" + second},
		{"empty repeated event", first, "event:\n" + second},
		{"empty repeated data", first, "data:\n" + second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cursor, revision := "", int64(-1)
			calls := 0
			refresh := func(int64) (bool, error) { calls++; return false, nil }
			if tc.previous != "" {
				if _, err := readOperationEvents(strings.NewReader(tc.previous), "p", "op", &cursor, &revision, refresh); err != nil {
					t.Fatal(err)
				}
			}
			saved, at, before := cursor, revision, calls
			if _, err := readOperationEvents(strings.NewReader(tc.invalid), "p", "op", &cursor, &revision, refresh); err == nil || cursor != saved || revision != at || calls != before {
				t.Fatalf("malformed notification advanced watch: cursor=%q revision=%d refreshes=%d err=%v", cursor, revision, calls, err)
			}
		})
	}
}

func TestWatchMalformedReconnectStopsBeforeAnotherSnapshot(t *testing.T) {
	var streams, reads atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/login":
			loginResponse(w)
		case "/v1/projects/p/operations/op/events":
			w.Header().Set("Content-Type", "text/event-stream")
			first := eventFixture("p", "op", 0)
			if streams.Add(1) == 1 {
				fmt.Fprint(w, first)
				return
			}
			want := strings.TrimPrefix(strings.SplitN(first, "\n", 2)[0], "id: ")
			if r.Header.Get("Last-Event-ID") != want {
				t.Error("wrong resume cursor")
			}
			fmt.Fprint(w, strings.Replace(eventFixture("p", "op", 1), `"revision":1`, `"revision":0,"revision":1`, 1))
		case "/v1/projects/p/operations/op":
			if reads.Add(1) > 3 {
				fmt.Fprint(w, `{"ProjectID":"p","ID":"op","Status":"succeeded","Revision":2}`)
				return
			}
			fmt.Fprint(w, `{"ProjectID":"p","ID":"op","Status":"running","Revision":1}`)
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	defer server.Close()
	c := openTest(t, server.URL, privateDir(t))
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.Login(ctx, "x@y.z", "pw"); err != nil {
		t.Fatal(err)
	}
	emits := 0
	err := c.Watch(ctx, "p", "op", time.Second, func(json.RawMessage) error { emits++; return nil })
	if err == nil || !strings.Contains(err.Error(), "invalid operation notification") || emits != 3 || reads.Load() != 3 || streams.Load() != 2 {
		t.Fatalf("watch accepted malformed reconnect: streams=%d reads=%d emits=%d err=%v", streams.Load(), reads.Load(), emits, err)
	}
}

func TestWatchRejectsSnapshotBehindResumedEvent(t *testing.T) {
	var streams, reads atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/login":
			loginResponse(w)
		case "/v1/projects/p/operations/op/events":
			w.Header().Set("Content-Type", "text/event-stream")
			if streams.Add(1) == 1 {
				fmt.Fprint(w, eventFixture("p", "op", 0))
				return
			}
			if r.Header.Get("Last-Event-ID") != "v1:cA:b3A:0" {
				t.Error("wrong resume cursor")
			}
			fmt.Fprint(w, eventFixture("p", "op", 1))
		case "/v1/projects/p/operations/op":
			if reads.Add(1) > 4 {
				fmt.Fprint(w, `{"ProjectID":"p","ID":"op","Status":"succeeded","Revision":2}`)
				return
			}
			fmt.Fprint(w, `{"ProjectID":"p","ID":"op","Status":"pending","Revision":0}`)
		default:
			t.Error("unexpected request")
			w.WriteHeader(404)
		}
	}))
	defer server.Close()
	c := openTest(t, server.URL, privateDir(t))
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.Login(ctx, "x@y.z", "pw"); err != nil {
		t.Fatal(err)
	}
	emits := 0
	err := c.Watch(ctx, "p", "op", time.Second, func(json.RawMessage) error { emits++; return nil })
	if err == nil || !strings.Contains(err.Error(), "revision") || emits != 3 || reads.Load() != 4 || streams.Load() != 2 {
		t.Fatalf("watch accepted a snapshot behind the resumed event: reads=%d streams=%d emits=%d err=%v", reads.Load(), streams.Load(), emits, err)
	}
}

func TestOperationEventHistoryLimitAcrossReconnect(t *testing.T) {
	cursor, revision, calls := "", int64(-1), 0
	refresh := func(int64) (bool, error) { calls++; return false, nil }
	read := func(body string) error {
		_, err := readOperationEvents(strings.NewReader(body), "p", "op", &cursor, &revision, refresh)
		return err
	}
	var history strings.Builder
	for i := 0; i < 64; i++ {
		history.WriteString(eventFixture("p", "op", i))
	}
	if err := read(history.String()); err != nil || calls != 64 || revision != 63 {
		t.Fatal("full history", err, calls, revision)
	}
	saved := cursor
	if err := read(eventFixture("p", "op", 63)); err != nil || calls != 64 || cursor != saved {
		t.Fatal("duplicate on reconnect", err, calls, cursor)
	}
	if err := read(eventFixture("p", "op", 64)); err == nil || calls != 64 || cursor != saved || revision != 63 {
		t.Fatal("65th revision crossed connection boundary", err, calls, cursor)
	}
}
