//go:build integration

package machines

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/operations"
)

// A report staged by the real writer cannot supersede the latest committed
// observation until commit. Pruning must leave the replay source untouched.
func TestRuntimeRetentionDuringObservation(t *testing.T) {
	s, db, ctx, cert, c := observationFixture(t)
	reports := make([]RuntimeObservation, 33)
	receipts := make([]ObservationReceipt, len(reports))
	base := runtimeReport(c, "running", true)
	for i := range reports {
		reports[i] = base
		reports[i].ReportKey = fmt.Sprintf("%032x", i+1)
		reports[i].ObservedAt = base.ObservedAt.Add(time.Duration(i-32) * time.Millisecond)
		if i < 32 {
			got, replay, err := s.ObserveRuntime(ctx, cert, reports[i])
			if err != nil || replay || !got.Applied {
				t.Fatal(i, replay, err)
			}
			receipts[i] = got
		}
	}
	// Age every event, including command and transitions. Pause only the
	// next runtime insert after it has reached the outbox in its transaction.
	if _, err := db.ExecContext(ctx, `UPDATE outbox_events SET created_at=now()-interval '2 days';
 CREATE FUNCTION pause_report() RETURNS trigger LANGUAGE plpgsql AS $$
 BEGIN
  PERFORM pg_advisory_xact_lock(TG_RELID::bigint);
  RETURN NEW;
 END $$;
 CREATE TRIGGER pause_report AFTER INSERT ON outbox_events FOR EACH ROW
 WHEN (NEW.event_type='machine.runtime_observed') EXECUTE FUNCTION pause_report()`); err != nil {
		t.Fatal(err)
	}
	history := func() string {
		t.Helper()
		var result string
		if err := db.QueryRowContext(ctx, `SELECT jsonb_agg(to_jsonb(e) ORDER BY operation_revision)::text FROM outbox_events e
 WHERE operation_id=$1 AND event_type IN ('operation.requested','operation.transitioned')`, c.OperationID).Scan(&result); err != nil {
			t.Fatal(err)
		}
		return result
	}
	before := history()
	gate, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer gate.Rollback()
	var pid int
	if err := gate.QueryRowContext(ctx, `SELECT pg_backend_pid() FROM pg_advisory_xact_lock('outbox_events'::regclass::oid::bigint)`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	type outcome struct {
		receipt ObservationReceipt
		replay  bool
		err     error
	}
	done := make(chan outcome, 1)
	go func() {
		r, replay, err := s.ObserveRuntime(ctx, cert, reports[32])
		done <- outcome{r, replay, err}
	}()
	for {
		var waiting bool
		if err := db.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM pg_stat_activity WHERE application_name=current_setting('application_name')
 AND $1=ANY(pg_blocking_pids(pid)))`, pid).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		select {
		case result := <-done:
			t.Fatal("writer did not reach outbox gate", result.err)
		case <-time.After(5 * time.Millisecond):
		}
	}
	store := operations.Store{DB: db}
	prune := func(want ...int64) {
		t.Helper()
		for _, n := range want {
			step, cancel := context.WithTimeout(ctx, 5*time.Second)
			got, err := store.PruneRuntimeEvents(step, time.Hour, 10)
			cancel()
			if err != nil || got != n {
				t.Fatal("prune count", got, n, err)
			}
		}
	}
	check := func(revision int) {
		t.Helper()
		var count, highest, stored int
		if err := db.QueryRowContext(ctx, `SELECT count(*),max(operation_revision),
 (SELECT count(*) FROM machine_runtime_observations WHERE operation_id=$1)
 FROM outbox_events WHERE operation_id=$1 AND event_type='machine.runtime_observed'`, c.OperationID).Scan(&count, &highest, &stored); err != nil || count != 1 || highest != revision || stored != revision {
			t.Fatal(count, highest, stored, err)
		}
	}
	prune(10, 10, 10, 1, 0)
	check(32)
	if err := gate.Commit(); err != nil {
		t.Fatal(err)
	}
	result := <-done
	if result.err != nil || result.replay || !result.receipt.Applied {
		t.Fatal("writer", result)
	}
	receipts[32] = result.receipt
	prune(1, 0)
	check(33)
	for i, r := range reports {
		got, replay, err := s.ObserveRuntime(ctx, cert, r)
		if err != nil || !replay || got != receipts[i] {
			t.Fatal("replay", i, replay, err)
		}
	}
	changed := reports[0]
	changed.ObservedAt = changed.ObservedAt.Add(time.Millisecond)
	if _, _, err := s.ObserveRuntime(ctx, cert, changed); !errors.Is(err, ErrConflict) {
		t.Fatal("changed replay", err)
	}
	check(33)
	if history() != before {
		t.Fatal("command or transition changed")
	}
}
