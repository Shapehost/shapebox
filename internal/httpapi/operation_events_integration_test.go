//go:build integration

package httpapi

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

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
	handler, e := New(service, config.Config{Listen: server.Listener.Addr().String(), ExternalOrigin: origin, DatabaseURLFile: "/test/database", DevLoopback: true})
	if e != nil {
		t.Fatal(e)
	}
	server.Config.Handler = handler
	server.Start()
	t.Cleanup(server.Close)
	return &eventFixture{db, ctx, service, handler.(*Handler), server, login.SessionToken, project, op.ID}
}
func (f *eventFixture) open(t *testing.T, cursor string) (*http.Response, context.CancelFunc) {
	t.Helper()
	ctx, cancel := context.WithTimeout(f.ctx, 8*time.Second)
	request, e := http.NewRequestWithContext(ctx, "GET", f.server.URL+"/v1/projects/"+f.project+"/operations/"+f.operation+"/events", nil)
	if e != nil {
		t.Fatal(e)
	}
	request.AddCookie(&http.Cookie{Name: "agents-cloud-dev", Value: f.token})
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
	r.AddCookie(&http.Cookie{Name: "agents-cloud-dev", Value: f.token})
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
	r.AddCookie(&http.Cookie{Name: "agents-cloud-dev", Value: f.token})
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
