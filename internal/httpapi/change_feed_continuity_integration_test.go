//go:build integration

package httpapi

import (
	"bufio"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/auth"
)

// Current writers produce at most three lifecycle events. Seed the protocol
// boundary directly so an extra row beyond a plausible head cannot be hidden
// by limiting the query to exactly the allowed number of notifications.
func TestChangeFeedHistoryBoundAndReplay(t *testing.T) {
	f := newEventFixture(t)
	if _, err := f.db.ExecContext(f.ctx, `WITH head AS (
 UPDATE operations SET revision=63,status='succeeded' WHERE id=$1 RETURNING id)
 INSERT INTO outbox_events(id,operation_id,event_type,operation_revision,payload,created_at)
 SELECT 'transition-'||(64-i),head.id,'operation.transitioned',i,'{"private":"not-for-events"}',
 '2026-01-01'::timestamptz - (i/2)*interval '1 second'
 FROM head CROSS JOIN generate_series(1,63) i`, f.operation); err != nil {
		t.Fatal(err)
	}
	cursor := func(rev int64) string {
		if rev < 0 {
			return ""
		}
		return eventCursor(f.project, f.operation, rev)
	}
	replay := func(after int64) []string {
		t.Helper()
		r, cancel := f.open(t, cursor(after))
		defer cancel()
		defer r.Body.Close()
		if r.StatusCode != http.StatusOK || r.Header.Get("Content-Type") != "text/event-stream" {
			t.Fatal("expected SSE", r.StatusCode)
		}
		reader := bufio.NewReader(r.Body)
		if line, err := reader.ReadString('\n'); err != nil || !strings.HasPrefix(line, ":") {
			t.Fatal("missing initial comment", err)
		}
		if line, err := reader.ReadString('\n'); err != nil || line != "\n" {
			t.Fatal("unterminated comment", err)
		}
		var frames []string
		for rev := after + 1; rev <= 63; rev++ {
			frame := readEvent(t, reader)
			prefix := "id: " + cursor(rev) + "\nevent: operation\ndata: "
			var event auth.OperationNotification
			kind := "operation.transitioned"
			if rev == 0 {
				kind = "operation.requested"
			}
			if !strings.HasPrefix(frame, prefix) || len(frame) > 2048 || strings.Contains(frame, "not-for-events") ||
				json.Unmarshal([]byte(strings.TrimPrefix(frame, prefix)), &event) != nil || event.Revision != rev || event.OperationID != f.operation || event.Type != kind || event.CreatedAt.IsZero() {
				t.Fatal("invalid notification", rev)
			}
			frames = append(frames, frame)
		}
		if tail, err := io.ReadAll(reader); err != nil || len(tail) != 0 {
			t.Fatal("unexpected terminal data", err)
		}
		waitStreamSlots(t, f.handler, 0)
		return frames
	}
	all := replay(-1)
	for _, after := range []int64{0, 31, 62, 63} {
		if !slices.Equal(replay(after), all[after+1:]) {
			t.Fatal("replay changed", after)
		}
	}
	changeFeedRefusal(t, f, cursor(64), 409, "event_cursor_ahead")
	if _, err := f.db.ExecContext(f.ctx, `INSERT INTO outbox_events(id,operation_id,event_type,operation_revision,payload)
 VALUES ('overflow',$1,'operation.transitioned',64,'{}')`, f.operation); err != nil {
		t.Fatal(err)
	}
	for _, head := range []int64{63, 64} {
		if _, err := f.db.ExecContext(f.ctx, `UPDATE operations SET revision=$2 WHERE id=$1`, f.operation, head); err != nil {
			t.Fatal(err)
		}
		for _, after := range []int64{-1, 62, head} {
			changeFeedRefusal(t, f, cursor(after), 409, "event_history_unavailable")
		}
	}
	waitStreamSlots(t, f.handler, 0)
}

func TestChangeFeedLiveGapBeforeConsumedCursor(t *testing.T) {
	f := newEventFixture(t)
	if _, err := f.db.ExecContext(f.ctx, `WITH head AS (
 UPDATE operations SET revision=1,status='running' WHERE id=$1 RETURNING id)
 INSERT INTO outbox_events(id,operation_id,event_type,operation_revision,payload)
 SELECT 'running',id,'operation.transitioned',1,'{}' FROM head`, f.operation); err != nil {
		t.Fatal(err)
	}
	r, cancel := f.open(t, eventCursor(f.project, f.operation, 0))
	defer cancel()
	defer r.Body.Close()
	reader := bufio.NewReader(r.Body)
	cursor := eventCursor(f.project, f.operation, 1)
	if !strings.HasPrefix(readEvent(t, reader), "id: "+cursor+"\n") {
		t.Fatal("missing running event")
	}
	// Remove the request and publish the next transition atomically. No poll
	// can legitimately observe a complete chain that includes revision 2.
	if _, err := f.db.ExecContext(f.ctx, `WITH head AS (
 UPDATE operations SET revision=2,status='succeeded' WHERE id=$1 RETURNING id),
 gap AS (DELETE FROM outbox_events WHERE operation_id=$1 AND operation_revision=0)
 INSERT INTO outbox_events(id,operation_id,event_type,operation_revision,payload)
 SELECT 'terminal',id,'operation.transitioned',2,'{}' FROM head`, f.operation); err != nil {
		t.Fatal(err)
	}
	if tail, err := io.ReadAll(reader); err != nil || len(tail) != 0 {
		t.Fatal("broken live history advanced or failed to close", err)
	}
	waitStreamSlots(t, f.handler, 0)
	changeFeedRefusal(t, f, cursor, 409, "event_history_unavailable")
	changeFeedRefusal(t, f, "", 409, "event_history_unavailable")
}
