//go:build integration

package httpapi

import (
	"bufio"
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/operations"
)

// OPS-12 C1, C3, C4 and C6. Hold one prune after its first deletion.
// A second pruner must skip both that row and the active lease, and the
// operation writer and its open stream must make progress before we unlock.
func TestRuntimeRetentionOperationStream(t *testing.T) {
	f := newEventFixture(t)
	store := operations.Store{DB: f.db}
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := f.db.ExecContext(f.ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`UPDATE outbox_events SET created_at=now()-interval '5 days',delivered_at=now() WHERE operation_id=$1`, f.operation)
	// Make revision 2 the first claimable event. Runtime revisions overlap
	// the operation cursor on purpose. The highest runtime revision is old too.
	exec(`INSERT INTO outbox_events(id,operation_id,event_type,operation_revision,payload,created_at,available_at)
 SELECT 'rt-'||n,$1,'machine.runtime_observed',n,'{"runtime":"never-stream"}',
 now()-interval '3 days'+n*interval '1 minute',now()-CASE WHEN n=2 THEN interval '2 days' ELSE interval '1 day' END
 FROM generate_series(1,4) n`, f.operation)
	leased, err := store.Claim(f.ctx, "lease-test", 1, time.Minute)
	if err != nil || len(leased) != 1 || leased[0].ID != "rt-2" {
		t.Fatal("lease", err)
	}
	lease := leased[0]
	exec(`CREATE FUNCTION hold_prune() RETURNS trigger LANGUAGE plpgsql AS $$
 BEGIN
  PERFORM pg_advisory_xact_lock(TG_RELID::bigint);
  RETURN OLD;
 END $$;
 CREATE TRIGGER hold_prune AFTER DELETE ON outbox_events FOR EACH ROW
 WHEN (OLD.id='rt-1') EXECUTE FUNCTION hold_prune()`)
	gate, err := f.db.BeginTx(f.ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer gate.Rollback()
	var pid int
	if err := gate.QueryRowContext(f.ctx, `SELECT pg_backend_pid() FROM pg_advisory_xact_lock('outbox_events'::regclass::oid::bigint)`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	response, cancel := f.open(t, "")
	defer cancel()
	defer response.Body.Close()
	reader := bufio.NewReader(response.Body)
	checkFrame := func(frame string, revision int64) string {
		t.Helper()
		cursor := eventCursor(f.project, f.operation, revision)
		if !strings.HasPrefix(frame, "id: "+cursor+"\n") || strings.Contains(frame, "never-stream") || strings.Contains(frame, "machine.runtime_observed") {
			t.Fatalf("bad event at revision %d", revision)
		}
		return cursor
	}
	first := readEvent(t, reader)
	cursor := checkFrame(first, 0)
	type result struct {
		n   int64
		err error
	}
	done := make(chan result, 1)
	ctx, stop := context.WithTimeout(f.ctx, 10*time.Second)
	defer stop()
	go func() {
		n, err := store.PruneRuntimeEvents(ctx, time.Hour, 1)
		done <- result{n, err}
	}()
	for {
		var waiting bool
		if err := f.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM pg_stat_activity WHERE application_name=current_setting('application_name') AND $1=ANY(pg_blocking_pids(pid)))`, pid).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		select {
		case got := <-done:
			t.Fatal("first prune missed gate", got)
		case <-time.After(5 * time.Millisecond):
		}
	}
	prune := func(want int64) {
		t.Helper()
		n, err := store.PruneRuntimeEvents(ctx, time.Hour, 10)
		if err != nil || n != want {
			t.Fatalf("removed %d, want %d: %v", n, want, err)
		}
	}
	prune(1)
	checkRuntime := func(want string) {
		t.Helper()
		var kept string
		if err := f.db.QueryRowContext(ctx, `SELECT string_agg(id,',' ORDER BY id) FROM outbox_events WHERE operation_id=$1 AND event_type='machine.runtime_observed'`, f.operation).Scan(&kept); err != nil || kept != want {
			t.Fatal("wrong visible rows", kept, err)
		}
	}
	checkRuntime("rt-1,rt-2,rt-4")
	if err := store.Ack(ctx, lease.ID, lease.Owner, lease.Token); err != nil {
		t.Fatal("lease lost during cleanup", err)
	}
	transition := func(state string, revision int64, fresh bool) {
		t.Helper()
		got, created, err := store.Transition(ctx, operations.TransitionRequest{OperationID: f.operation, ProjectID: f.project, Key: state, Status: state, ExpectedRevision: revision - 1})
		if err != nil || created != fresh || got.Revision != revision || got.Status != state {
			t.Fatal(state, created, err)
		}
	}
	transition("running", 1, true)
	transition("succeeded", 2, true)
	running, terminal := readEvent(t, reader), readEvent(t, reader)
	checkFrame(running, 1)
	checkFrame(terminal, 2)
	if tail, err := io.ReadAll(reader); err != nil || len(tail) != 0 {
		t.Fatal("terminal close", err)
	}
	if err := gate.Commit(); err != nil {
		t.Fatal(err)
	}
	if got := <-done; got.err != nil || got.n != 1 {
		t.Fatal("first prune", got)
	}
	// Confirmed delivery alone never removes the command. The only other
	// eligible row is now the acknowledged runtime observation.
	history := func() string {
		t.Helper()
		var raw string
		if err := f.db.QueryRowContext(ctx, `SELECT jsonb_agg(to_jsonb(e) ORDER BY operation_revision)::text FROM outbox_events e
 WHERE operation_id=$1 AND event_type IN ('operation.requested','operation.transitioned')`, f.operation).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		return raw
	}
	before := history()
	prune(1)
	prune(0)
	checkRuntime("rt-4")
	if history() != before {
		t.Fatal("operation history changed")
	}
	if err := store.Ack(ctx, lease.ID, lease.Owner, lease.Token); !errors.Is(err, operations.ErrLeaseLost) {
		t.Fatal("stale lease", err)
	}
	transition("running", 1, false)
	transition("succeeded", 2, false)
	for _, test := range []struct{ after, want string }{
		{"", first + running + terminal},
		{cursor, running + terminal},
		{eventCursor(f.project, f.operation, 1), terminal},
		{eventCursor(f.project, f.operation, 2), ""},
	} {
		resp, closeStream := f.open(t, test.after)
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		closeStream()
		_, frames, ok := strings.Cut(string(body), "\n\n")
		if err != nil || resp.StatusCode != 200 || !ok || frames != test.want {
			t.Fatal("replay changed", test.after, resp.StatusCode, err)
		}
	}
	waitStreamSlots(t, f.handler, 0)
}
