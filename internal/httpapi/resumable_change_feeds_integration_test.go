//go:build integration

package httpapi

import (
	"bufio"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/operations"
)

// Exercise the existing operation SSE boundary. No project or pool feed is enabled.
func changeFeedRefusal(t *testing.T, f *eventFixture, cursor string, status int, code string) {
	t.Helper()
	r, cancel := f.open(t, cursor)
	defer cancel()
	defer r.Body.Close()
	var refusal map[string]string
	body, err := io.ReadAll(r.Body)
	if r.StatusCode != status || r.Header.Get("Content-Type") == "text/event-stream" ||
		err != nil || json.Unmarshal(body, &refusal) != nil || refusal["error"] != code {
		t.Fatalf("unexpected stream response %d %q", r.StatusCode, refusal["error"])
	}
	if status != 429 && len(refusal) != 1 {
		t.Fatal("unexpected refusal details")
	}
	if status == 429 && (len(refusal) != 2 || refusal["scope"] != "session" || r.Header.Get("Retry-After") != "2") {
		t.Fatal("missing session backoff")
	}
}

func TestChangeFeedRestartReplayAndGapRecovery(t *testing.T) {
	f := newEventFixture(t)
	r, cancel := f.open(t, "")
	frame := readEvent(t, bufio.NewReader(r.Body))
	cancel()
	r.Body.Close()
	cursor, _, _ := strings.Cut(strings.TrimPrefix(frame, "id: "), "\n")
	if cursor != eventCursor(f.project, f.operation, 0) {
		t.Fatal("missing requested cursor")
	}
	waitStreamSlots(t, f.handler, 0)
	f.server.Close()
	store := operations.Store{DB: f.db}
	for i, state := range []string{"running", "succeeded"} {
		if _, _, err := store.Transition(f.ctx, operations.TransitionRequest{ProjectID: f.project, OperationID: f.operation, Key: state, ExpectedRevision: int64(i), Status: state}); err != nil {
			t.Fatal(err)
		}
	}
	// Recreate the service and handler without carrying any in-memory cursor state.
	f.service = auth.NewService(f.db)
	f.server = httptest.NewUnstartedServer(nil)
	addr := f.server.Listener.Addr().String()
	handler, err := New(f.service, config.Config{Listen: addr, ExternalOrigin: "http://" + addr, DatabaseURLFile: "/test/database", DevLoopback: true})
	if err != nil {
		t.Fatal(err)
	}
	f.handler = handler.(*Handler)
	f.server.Config.Handler = handler
	f.server.Start()
	t.Cleanup(f.server.Close)
	for i := 0; i < 2; i++ {
		r, cancel = f.open(t, cursor)
		reader := bufio.NewReader(r.Body)
		for rev := int64(1); rev <= 2; rev++ {
			frame = readEvent(t, reader)
			want := "id: " + eventCursor(f.project, f.operation, rev) + "\nevent: operation\ndata: "
			var fields map[string]any
			if !strings.HasPrefix(frame, want) || json.Unmarshal([]byte(strings.TrimPrefix(frame, want)), &fields) != nil ||
				len(fields) != 4 || fields["operation_id"] != f.operation || fields["revision"] != float64(rev) ||
				fields["type"] != "operation.transitioned" || fields["created_at"] == nil {
				t.Fatal("unexpected notification shape or replay order")
			}
		}
		tail, err := io.ReadAll(reader)
		cancel()
		r.Body.Close()
		if err != nil || len(tail) != 0 {
			t.Fatal("unexpected terminal stream tail")
		}
	}
	// Even a gap behind the last consumed cursor must fail, including at the head.
	if _, err = f.db.ExecContext(f.ctx, `DELETE FROM outbox_events WHERE operation_id=$1 AND event_type='operation.transitioned' AND operation_revision=1`, f.operation); err != nil {
		t.Fatal(err)
	}
	for _, after := range []string{cursor, eventCursor(f.project, f.operation, 2)} {
		changeFeedRefusal(t, f, after, 409, "event_history_unavailable")
	}
	req := httptest.NewRequest("GET", f.server.URL+"/v1/projects/"+f.project+"/operations/"+f.operation, nil)
	req.AddCookie(&http.Cookie{Name: "shapebox-dev", Value: f.token})
	w := httptest.NewRecorder()
	f.handler.ServeHTTP(w, req)
	var op operations.Operation
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &op) != nil || op.ID != f.operation || op.ProjectID != f.project || op.Revision != 2 || op.Status != "succeeded" {
		t.Fatal("authorized current state unavailable after history loss")
	}
	changeFeedRefusal(t, f, "", 409, "event_history_unavailable")
}

func TestChangeFeedSessionIsolationAndRevokedReconnect(t *testing.T) {
	f := newEventFixture(t)
	second := *f
	login, err := f.service.Login(f.ctx, "events-http@example.test", "long HTTP events password")
	if err != nil {
		t.Fatal(err)
	}
	second.token = login.SessionToken
	var readers []*bufio.Reader
	for range 2 {
		r, cancel := f.open(t, "")
		defer cancel()
		defer r.Body.Close()
		reader := bufio.NewReader(r.Body)
		readEvent(t, reader)
		readers = append(readers, reader)
	}
	changeFeedRefusal(t, f, "", 429, "too_many_streams")
	r, cancel := second.open(t, "")
	defer cancel()
	defer r.Body.Close()
	survivor := bufio.NewReader(r.Body)
	readEvent(t, survivor)
	if err = f.service.Logout(f.ctx, f.token); err != nil {
		t.Fatal(err)
	}
	if _, _, err = (&operations.Store{DB: f.db}).Transition(f.ctx, operations.TransitionRequest{ProjectID: f.project, OperationID: f.operation, Key: "running", Status: "running"}); err != nil {
		t.Fatal(err)
	}
	for _, reader := range readers {
		tail, err := io.ReadAll(reader)
		if err != nil || strings.Contains(string(tail), "data:") {
			t.Fatal("revoked session received data or failed to close")
		}
	}
	changeFeedRefusal(t, f, eventCursor(f.project, f.operation, 0), 401, "unauthorized")
	if !strings.Contains(readEvent(t, survivor), eventCursor(f.project, f.operation, 1)) {
		t.Fatal("second session lost progress")
	}
	waitStreamSlots(t, f.handler, 1)
	cancel()
	waitStreamSlots(t, f.handler, 0)
}

func TestChangeFeedForeignHistoryIsConcealed(t *testing.T) {
	f := newEventFixture(t)
	const foreign = "outside"
	if _, err := f.db.ExecContext(f.ctx, `INSERT INTO projects(id,name) VALUES($1,'Other project')`, foreign); err != nil {
		t.Fatal(err)
	}
	op, _, err := (&operations.Store{DB: f.db}).Admit(f.ctx, operations.Request{ProjectID: foreign, Action: "machine.create", IdempotencyKey: "foreign", DesiredState: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	other := *f
	other.project, other.operation = foreign, op.ID
	// A valid cursor syntactically ahead of the actual head must not reveal that head.
	changeFeedRefusal(t, &other, eventCursor(foreign, op.ID, 99), 404, "not_found")
	changeFeedRefusal(t, &other, "", 404, "not_found")
	other.project = f.project
	changeFeedRefusal(t, &other, "", 404, "not_found")
	changeFeedRefusal(t, f, eventCursor(foreign, op.ID, 0), 400, "invalid_event_cursor")
	waitStreamSlots(t, f.handler, 0)
}
