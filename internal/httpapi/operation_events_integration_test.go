//go:build integration

package httpapi

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/operations"
)

type eventFixture struct {
	db                        *sql.DB
	ctx                       context.Context
	service                   *auth.Service
	handler                   *Handler
	server                    *httptest.Server
	token, project, operation string
}

func newEventFixture(t *testing.T) *eventFixture {
	t.Helper()
	return eventFixtureWithHandler(t, nil)
}

func eventFixtureWithHandler(t *testing.T, wrap func(*eventFixture, config.Config) http.Handler) *eventFixture {
	t.Helper()
	db, ctx := httpDatabase(t)
	service := auth.NewService(db)
	bootstrap, e := auth.GenerateToken()
	if e != nil {
		t.Fatal(e)
	}
	if e = service.IssueBootstrap(ctx, bootstrap, time.Minute); e != nil {
		t.Fatal(e)
	}
	login, e := service.RedeemBootstrap(ctx, bootstrap, "events-http@example.test", "long HTTP events password", "Events")
	if e != nil {
		t.Fatal(e)
	}
	projects, e := service.Projects(ctx, login.SessionToken)
	if e != nil {
		t.Fatal(e)
	}
	project := projects[0].ID
	op, _, e := (&operations.Store{DB: db}).Admit(ctx, operations.Request{ProjectID: project, Action: "machine.create", IdempotencyKey: "http", DesiredState: json.RawMessage(`{"artifact_secret":"never-stream"}`)})
	if e != nil {
		t.Fatal(e)
	}
	server := httptest.NewUnstartedServer(nil)
	origin := "http://" + server.Listener.Addr().String()
	cfg := config.Config{Listen: server.Listener.Addr().String(), ExternalOrigin: origin, DatabaseURLFile: "/test/database", DevLoopback: true}
	handler, e := New(service, cfg)
	if e != nil {
		t.Fatal(e)
	}
	f := &eventFixture{db, ctx, service, handler.(*Handler), server, login.SessionToken, project, op.ID}
	if wrap != nil {
		handler = wrap(f, cfg)
	}
	server.Config.Handler = handler
	server.Start()
	t.Cleanup(server.Close)
	return f
}
func (f *eventFixture) open(t *testing.T, cursor string) (*http.Response, context.CancelFunc) {
	t.Helper()
	ctx, cancel := context.WithTimeout(f.ctx, 8*time.Second)
	request, e := http.NewRequestWithContext(ctx, "GET", f.server.URL+"/v1/projects/"+f.project+"/operations/"+f.operation+"/events", nil)
	if e != nil {
		t.Fatal(e)
	}
	request.AddCookie(&http.Cookie{Name: "shapebox-dev", Value: f.token})
	if cursor != "" {
		request.Header.Set("Last-Event-ID", cursor)
	}
	response, e := http.DefaultClient.Do(request)
	if e != nil {
		cancel()
		t.Fatal(e)
	}
	return response, cancel
}
func readEvent(t *testing.T, reader *bufio.Reader) string {
	t.Helper()
	var frame strings.Builder
	for {
		line, e := reader.ReadString('\n')
		if e != nil {
			t.Fatal(e)
		}
		frame.WriteString(line)
		if line == "\n" {
			value := frame.String()
			frame.Reset()
			if strings.Contains(value, "data:") {
				return value
			}
		}
	}
}
func waitStreamSlots(t *testing.T, h *Handler, want int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		got, _, _ := h.eventPool.InUse()
		if got == want {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("stream slots not released")
}
func TestOperationSSEDurableReplayAndTerminalClose(t *testing.T) {
	f := newEventFixture(t)
	response, cancel := f.open(t, "")
	reader := bufio.NewReader(response.Body)
	first := readEvent(t, reader)
	if response.StatusCode != 200 || response.Header.Get("Content-Type") != "text/event-stream" || !strings.Contains(first, "operation.requested") || strings.Contains(first, "artifact_secret") || strings.Contains(first, "payload") {
		t.Fatal("unsafe initial SSE", first)
	}
	cancel()
	response.Body.Close()
	waitStreamSlots(t, f.handler, 0)
	store := operations.Store{DB: f.db}
	for i, state := range []string{"running", "succeeded"} {
		if _, _, e := store.Transition(f.ctx, operations.TransitionRequest{ProjectID: f.project, OperationID: f.operation, Key: state, ExpectedRevision: int64(i), Status: state}); e != nil {
			t.Fatal(e)
		}
	}
	response, cancel = f.open(t, eventCursor(f.project, f.operation, 0))
	defer cancel()
	data, e := io.ReadAll(response.Body)
	response.Body.Close()
	if e != nil {
		t.Fatal(e)
	}
	text := string(data)
	if strings.Count(text, "event: operation") != 2 || !strings.Contains(text, eventCursor(f.project, f.operation, 1)) || !strings.Contains(text, eventCursor(f.project, f.operation, 2)) || strings.Contains(text, "operation.requested") {
		t.Fatal("reconnect replay incorrect", text)
	}
	for _, cursor := range []string{eventCursor(f.project, f.operation, 3), eventCursor("wrong", f.operation, 1), "broken"} {
		response, cancel = f.open(t, cursor)
		io.Copy(io.Discard, response.Body)
		response.Body.Close()
		cancel()
		want := 400
		if cursor == eventCursor(f.project, f.operation, 3) {
			want = 409
		}
		if response.StatusCode != want {
			t.Fatal("cursor status", response.StatusCode, want)
		}
	}
	response, cancel = f.open(t, eventCursor(f.project, f.operation, 2))
	data, e = io.ReadAll(response.Body)
	response.Body.Close()
	cancel()
	if e != nil || strings.Contains(string(data), "data:") {
		t.Fatal("latest cursor replayed duplicate")
	}
}
func TestOperationSSEAuthorizationRevocationClosesBeforeNewData(t *testing.T) {
	for _, kind := range []string{"logout", "membership", "disabled"} {
		t.Run(kind, func(t *testing.T) {
			f := newEventFixture(t)
			response, cancel := f.open(t, "")
			defer cancel()
			reader := bufio.NewReader(response.Body)
			readEvent(t, reader)
			switch kind {
			case "logout":
				if e := f.service.Logout(f.ctx, f.token); e != nil {
					t.Fatal(e)
				}
			case "membership":
				if _, e := f.db.ExecContext(f.ctx, `DELETE FROM project_memberships WHERE project_id=$1`, f.project); e != nil {
					t.Fatal(e)
				}
			case "disabled":
				if _, e := f.db.ExecContext(f.ctx, `UPDATE auth_users SET disabled_at=clock_timestamp()`); e != nil {
					t.Fatal(e)
				}
			}
			if _, _, e := (&operations.Store{DB: f.db}).Transition(f.ctx, operations.TransitionRequest{ProjectID: f.project, OperationID: f.operation, Key: "running", Status: "running"}); e != nil {
				t.Fatal(e)
			}
			remainder, e := io.ReadAll(reader)
			response.Body.Close()
			if e != nil {
				t.Fatal(e)
			}
			if strings.Contains(string(remainder), "data:") {
				t.Fatal("event emitted after authorization revoked", string(remainder))
			}
			waitStreamSlots(t, f.handler, 0)
		})
	}
}
func TestOperationSSEViewerScopeCapAndCancellation(t *testing.T) {
	f := newEventFixture(t)
	if _, e := f.db.ExecContext(f.ctx, `UPDATE project_memberships SET role='viewer' WHERE project_id=$1`, f.project); e != nil {
		t.Fatal(e)
	}
	a, ca := f.open(t, "")
	defer ca()
	readEvent(t, bufio.NewReader(a.Body))
	b, cb := f.open(t, "")
	defer cb()
	readEvent(t, bufio.NewReader(b.Body))
	third, cc := f.open(t, "")
	if third.StatusCode != 429 {
		t.Fatal("stream cap status", third.StatusCode)
	}
	third.Body.Close()
	cc()
	ca()
	a.Body.Close()
	cb()
	b.Body.Close()
	waitStreamSlots(t, f.handler, 0)
	original := f.project
	f.project = "foreign"
	denied, cancel := f.open(t, "")
	if denied.StatusCode != 404 {
		t.Fatal("foreign scope disclosed", denied.StatusCode)
	}
	denied.Body.Close()
	cancel()
	f.project = original
}

// A writer that cannot flush (disconnected/slow consumer) must release its slot.
// Real network deadlines are installed through ResponseController before writes.
type failedEventWriter struct {
	header   http.Header
	deadline time.Time
	writes   int
}

func (w *failedEventWriter) Header() http.Header { return w.header }
func (w *failedEventWriter) WriteHeader(int)     {}
func (w *failedEventWriter) Write([]byte) (int, error) {
	w.writes++
	if w.deadline.IsZero() {
		panic("write without deadline")
	}
	return 0, io.ErrClosedPipe
}
func (w *failedEventWriter) SetWriteDeadline(value time.Time) error { w.deadline = value; return nil }
func (w *failedEventWriter) FlushError() error                      { return io.ErrClosedPipe }
func TestOperationSSEWriteFailureAndDatabaseFailureRelease(t *testing.T) {
	f := newEventFixture(t)
	r := httptest.NewRequest("GET", f.server.URL+"/v1/projects/"+f.project+"/operations/"+f.operation+"/events", nil)
	r.AddCookie(&http.Cookie{Name: "shapebox-dev", Value: f.token})
	writer := &failedEventWriter{header: make(http.Header)}
	f.handler.ServeHTTP(writer, r)
	if writer.writes != 1 {
		t.Fatal("failed writer retried")
	}
	waitStreamSlots(t, f.handler, 0)
	if _, e := f.db.ExecContext(f.ctx, `ALTER TABLE outbox_events RENAME TO unavailable_events`); e != nil {
		t.Fatal(e)
	}
	response, cancel := f.open(t, "")
	response.Body.Close()
	cancel()
	if response.StatusCode != 503 {
		t.Fatal("database failure did not fail closed", response.StatusCode)
	}
	waitStreamSlots(t, f.handler, 0)
}

// Accept the preamble, then fail while delivering the first lifecycle frame.
type interruptedEventWriter struct {
	failedEventWriter
	short   bool
	flushes int
	first   string
}

func (w *interruptedEventWriter) Write(frame []byte) (int, error) {
	w.writes++
	if w.writes == 2 {
		w.first = string(frame)
		if w.short {
			return len(frame) - 1, nil
		}
	}
	return len(frame), nil
}

func (w *interruptedEventWriter) FlushError() error {
	w.flushes++
	if !w.short && w.flushes == 2 {
		return io.ErrClosedPipe
	}
	return nil
}

func TestOperationSSEInterruptedFrameReplay(t *testing.T) {
	for _, failure := range []struct {
		name        string
		short       bool
		wantFlushes int
	}{{"short write", true, 1}, {"flush failure", false, 2}} {
		t.Run(failure.name, func(t *testing.T) {
			f := newEventFixture(t)
			store := operations.Store{DB: f.db}
			for i, state := range []string{"running", "succeeded"} {
				if _, _, err := store.Transition(f.ctx, operations.TransitionRequest{ProjectID: f.project, OperationID: f.operation, Key: state, ExpectedRevision: int64(i), Status: state}); err != nil {
					t.Fatal(err)
				}
			}
			r := httptest.NewRequest("GET", f.server.URL+"/v1/projects/"+f.project+"/operations/"+f.operation+"/events", nil)
			r.AddCookie(&http.Cookie{Name: "shapebox-dev", Value: f.token})
			w := &interruptedEventWriter{failedEventWriter: failedEventWriter{header: make(http.Header)}, short: failure.short}
			f.handler.ServeHTTP(w, r)
			if w.writes != 2 || w.flushes != failure.wantFlushes || !w.deadline.IsZero() {
				t.Fatalf("interrupted stream: writes=%d flushes=%d deadline=%v", w.writes, w.flushes, w.deadline)
			}
			waitStreamSlots(t, f.handler, 0)
			// No complete event reached the consumer, so reconnect without a cursor.
			resp, cancel := f.open(t, "")
			defer cancel()
			defer resp.Body.Close()
			reader := bufio.NewReader(resp.Body)
			for rev := int64(0); rev <= 2; rev++ {
				frame := readEvent(t, reader)
				if !strings.HasPrefix(frame, "id: "+eventCursor(f.project, f.operation, rev)+"\n") || rev == 0 && frame != w.first {
					t.Fatalf("incorrect replay at revision %d", rev)
				}
			}
			if _, err := reader.ReadByte(); err != io.EOF {
				t.Fatal("expected terminal close", err)
			}
			waitStreamSlots(t, f.handler, 0)
		})
	}
}

// The HTTP abstraction must bound a blocked write, not just a failed flush.
type slowEventWriter struct{ failedEventWriter }

func (w *slowEventWriter) Write([]byte) (int, error) {
	if w.deadline.IsZero() {
		panic("slow write without deadline")
	}
	time.Sleep(time.Until(w.deadline))
	return 0, context.DeadlineExceeded
}
func TestOperationSSESlowConsumerDeadline(t *testing.T) {
	f := newEventFixture(t)
	r := httptest.NewRequest("GET", f.server.URL+"/v1/projects/"+f.project+"/operations/"+f.operation+"/events", nil)
	r.AddCookie(&http.Cookie{Name: "shapebox-dev", Value: f.token})
	writer := &slowEventWriter{failedEventWriter{header: make(http.Header)}}
	started := time.Now()
	f.handler.ServeHTTP(writer, r)
	if elapsed := time.Since(started); elapsed > operationStreamWrite+2*time.Second || elapsed < operationStreamWrite {
		t.Fatal("slow consumer write was not deadline bounded", elapsed)
	}
	waitStreamSlots(t, f.handler, 0)
}

// OPS-12 F6 (docs/design/outbox-retention.md): the event API replays only
// requested and transitioned rows, contiguous from revision 0. Runtime rows
// of the operation never reach the stream, and removing them (the O3 prune)
// leaves the answer byte for byte the same. A missing history row is a gap
// and is refused with 409 event_history_unavailable.
func TestOperationSSEHistoryIgnoresRuntimeRowsAndRefusesGaps(t *testing.T) {
	f := newEventFixture(t)
	store := operations.Store{DB: f.db}
	for i, state := range []string{"running", "succeeded"} {
		if _, _, e := store.Transition(f.ctx, operations.TransitionRequest{ProjectID: f.project, OperationID: f.operation, Key: state, ExpectedRevision: int64(i), Status: state}); e != nil {
			t.Fatal(e)
		}
	}
	replay := func() (int, string) {
		t.Helper()
		response, cancel := f.open(t, "")
		defer cancel()
		data, e := io.ReadAll(response.Body)
		response.Body.Close()
		if e != nil {
			t.Fatal(e)
		}
		return response.StatusCode, string(data)
	}
	// The operation is terminal, so each replay ends after its history.
	status, clean := replay()
	if status != 200 || strings.Count(clean, "event: operation") != 3 {
		t.Fatal("baseline replay", status, clean)
	}
	if _, e := f.db.ExecContext(f.ctx, `INSERT INTO outbox_events(id,operation_id,event_type,operation_revision,payload) SELECT 'rt-'||g,$1,'machine.runtime_observed',g,'{"runtime_secret":"never-stream"}' FROM generate_series(1,5) g`, f.operation); e != nil {
		t.Fatal(e)
	}
	status, withRuntime := replay()
	if status != 200 || withRuntime != clean || strings.Contains(withRuntime, "runtime") {
		t.Fatal("runtime rows changed the replay", status, withRuntime)
	}
	if _, e := f.db.ExecContext(f.ctx, `DELETE FROM outbox_events WHERE operation_id=$1 AND event_type='machine.runtime_observed'`, f.operation); e != nil {
		t.Fatal(e)
	}
	if status, pruned := replay(); status != 200 || pruned != clean {
		t.Fatal("a runtime prune changed the replay", status, pruned)
	}
	if _, e := f.db.ExecContext(f.ctx, `DELETE FROM outbox_events WHERE operation_id=$1 AND event_type='operation.transitioned' AND operation_revision=1`, f.operation); e != nil {
		t.Fatal(e)
	}
	if status, body := replay(); status != 409 || !strings.Contains(body, "event_history_unavailable") {
		t.Fatal("gap answer", status, body)
	}
}

// TestOperationSSENativeBrowserReplay deliberately ends the first HTTP stream
// after Chromium dispatches revision zero. The same EventSource must supply
// the resume header to a new handler with no in-memory state.
func TestOperationSSENativeBrowserReplay(t *testing.T) {
	operationBrowserReplay(t, false)
}

func TestOperationSSEDashboardReplay(t *testing.T) {
	operationBrowserReplay(t, true)
}

func operationBrowserReplay(t *testing.T, dashboard bool) {
	t.Helper()
	if os.Getenv("SHAPEBOX_OPERATION_BROWSER") != "1" {
		t.Skip("set SHAPEBOX_OPERATION_BROWSER=1 with Playwright and Chromium installed")
	}
	dbcfg, err := pgx.ParseConfig(os.Getenv("SHAPEBOX_TEST_DATABASE_URL"))
	if err != nil || !oidcBrowserDatabaseAllowed(dbcfg) {
		t.Fatal("isolated loopback database required")
	}
	var streams atomic.Int32
	var resumedLookup atomic.Bool
	var replacement *Handler
	f := eventFixtureWithHandler(t, func(f *eventFixture, cfg config.Config) http.Handler {
		next, err := New(auth.NewService(f.db), cfg)
		if err != nil {
			t.Fatal(err)
		}
		replacement = next.(*Handler)
		observed := errors.New("browser acknowledged revision zero")
		ctx, disconnect := context.WithCancelCause(f.ctx)
		t.Cleanup(func() { disconnect(context.Canceled) })
		done := make(chan struct{})
		path := "/v1/projects/" + f.project + "/operations/" + f.operation
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == path || r.URL.Path == path+"/events" {
				session := r.CookiesNamed("shapebox-dev")
				if r.Method != http.MethodGet || len(session) != 1 || session[0].Value != f.token {
					t.Error("operation request did not retain the browser session")
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				if r.URL.Path == path && streams.Load() == 2 {
					resumedLookup.Store(true)
				}
			}
			switch r.URL.Path {
			case "/":
				if dashboard {
					replacement.ServeHTTP(w, r)
					return
				}
				w.Header().Set("Content-Type", "text/html")
				io.WriteString(w, "<!doctype html><title>Operation replay</title>")
			case "/observed":
				if streams.Load() != 1 || ctx.Err() != nil {
					t.Error("unexpected browser acknowledgement")
					w.WriteHeader(http.StatusConflict)
					return
				}
				disconnect(observed)
				w.WriteHeader(http.StatusNoContent)
			case path + "/events":
				switch streams.Add(1) {
				case 1:
					defer close(done)
					stop := context.AfterFunc(r.Context(), func() { disconnect(r.Context().Err()) })
					defer stop()
					f.handler.ServeHTTP(w, r.WithContext(ctx))
					if context.Cause(ctx) != observed || r.Context().Err() != nil {
						t.Error("stream ended before browser acknowledgement")
						return
					}
					// Commit both changes while neither handler is streaming.
					store := operations.Store{DB: f.db}
					for i, state := range []string{"running", "succeeded"} {
						if _, _, err := store.Transition(f.ctx, operations.TransitionRequest{ProjectID: f.project, OperationID: f.operation, Key: state, ExpectedRevision: int64(i), Status: state}); err != nil {
							t.Error(err)
							return
						}
					}
				case 2:
					if r.Header.Get("Last-Event-ID") != eventCursor(f.project, f.operation, 0) {
						t.Error("wrong native resume header")
						w.WriteHeader(400)
						return
					}
					select {
					case <-done:
					case <-f.ctx.Done():
						w.WriteHeader(503)
						return
					}
					replacement.ServeHTTP(w, r)
				default:
					t.Error("unexpected extra stream")
					w.WriteHeader(204)
				}
			default:
				replacement.ServeHTTP(w, r)
			}
		})
	})
	input, err := json.Marshal(map[string]string{"origin": f.server.URL, "token": f.token, "project": f.project, "operation": f.operation})
	if err != nil {
		t.Fatal(err)
	}
	client := "testdata/operation_replay.mjs"
	if dashboard {
		client = "testdata/operation_dashboard_replay.mjs"
	}
	cmd := exec.CommandContext(f.ctx, "node", client)
	for _, key := range []string{"PATH", "HOME", "TMPDIR", "PLAYWRIGHT_BROWSERS_PATH", "SHAPEBOX_PLAYWRIGHT_MODULE"} {
		if value, ok := os.LookupEnv(key); ok {
			cmd.Env = append(cmd.Env, key+"="+value)
		}
	}
	cmd.Stdin = bytes.NewReader(input)
	out, err := cmd.Output()
	var report struct {
		Passed         bool
		Stage, Version string
	}
	if json.Unmarshal(out, &report) != nil || err != nil || !report.Passed || streams.Load() != 2 || !resumedLookup.Load() {
		t.Fatal("browser replay failed", report.Stage, streams.Load(), err)
	}
	waitStreamSlots(t, f.handler, 0)
	waitStreamSlots(t, replacement, 0)
	t.Log("native reconnect, revisions 0/1/2, confirmed terminal GET, Chromium", report.Version)
}
