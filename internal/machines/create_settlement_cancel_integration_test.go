//go:build integration

package machines

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
)

// Interrupt each settlement after the reservation write, before commit.
// Only the receipt is retried. No second create or deletion is requested.
func TestFailedCreateSettlementCancellation(t *testing.T) {
	s, db, ctx, cert, c := observationFixture(t)
	key, err := executiongrant.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if s.signer, err = executiongrant.NewSigner(key); err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{
		`CREATE FUNCTION wait_after_release() RETURNS trigger LANGUAGE plpgsql AS $$
 BEGIN
 PERFORM pg_advisory_xact_lock(hashtextextended(NEW.machine_id,0));
 RETURN NEW;
 END$$`,
		`CREATE TRIGGER wait_after_release AFTER UPDATE ON machine_reservations
 FOR EACH ROW WHEN (OLD.compute_released_at IS DISTINCT FROM NEW.compute_released_at
 OR OLD.released_at IS DISTINCT FROM NEW.released_at) EXECUTE FUNCTION wait_after_release()`,
	} {
		if _, err := db.ExecContext(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	interrupt := func(call func(context.Context) error) {
		t.Helper()
		wait, stop := context.WithTimeout(ctx, 10*time.Second)
		defer stop()
		var workers sync.WaitGroup
		defer workers.Wait()
		gate, err := db.BeginTx(wait, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer gate.Rollback()
		var owner int
		if err := gate.QueryRowContext(wait, `SELECT pg_backend_pid() FROM pg_advisory_xact_lock(hashtextextended($1,0))`, c.MachineID).Scan(&owner); err != nil {
			t.Fatal(err)
		}
		caller, cancel := context.WithCancel(wait)
		defer cancel()
		done := make(chan error, 1)
		workers.Go(func() { done <- call(caller) })
		for {
			var blocked bool
			if err := db.QueryRowContext(wait, `SELECT EXISTS(SELECT FROM pg_stat_activity
 WHERE application_name=current_setting('application_name') AND wait_event_type='Lock'
 AND wait_event='advisory' AND $1=ANY(pg_blocking_pids(pid)))`, owner).Scan(&blocked); err != nil {
				t.Fatal(err)
			}
			if blocked {
				break
			}
			select {
			case err := <-done:
				t.Fatal("returned before reservation update", err)
			case <-time.After(5 * time.Millisecond):
			}
		}
		cancel()
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Fatal("expected caller cancellation", err)
			}
		case <-wait.Done():
			t.Fatal("settlement did not return while blocked")
		}
	}
	// Ordinary deletion releases the entire reservation with released_at.
	// disk_released_at alone records a separate disk release.
	type state struct {
		computeAt                                    string
		compute, disk, full                          bool
		observations, transitions, events, completed int
	}
	read := func() state {
		t.Helper()
		var v state
		if err := db.QueryRowContext(ctx, `SELECT COALESCE(compute_released_at::text,''),compute_released_at IS NOT NULL,
 (disk_released_at IS NOT NULL OR released_at IS NOT NULL),released_at IS NOT NULL,
 (SELECT count(*) FROM machine_runtime_observations WHERE machine_id=$1),
 (SELECT count(*) FROM operation_transitions),
 (SELECT count(*) FROM outbox_events),
 (SELECT count(*) FROM machine_deletions WHERE machine_id=$1 AND completed_at IS NOT NULL)
 FROM machine_reservations WHERE machine_id=$1`, c.MachineID).Scan(&v.computeAt, &v.compute, &v.disk, &v.full, &v.observations, &v.transitions, &v.events, &v.completed); err != nil {
			t.Fatal(err)
		}
		return v
	}
	report := runtimeReport(c, "stopped", false)
	before := read()
	interrupt(func(caller context.Context) error {
		r, replayed, err := s.ObserveRuntime(caller, cert, report)
		if replayed || r != (ObservationReceipt{}) {
			return errors.New("uncommitted observation returned")
		}
		return err
	})
	if got := read(); got != before || got.compute || got.disk || got.full {
		t.Fatal("partial observation", before, got)
	}
	first, replayed, err := s.ObserveRuntime(ctx, cert, report)
	if err != nil || replayed || !first.Applied || !first.ReservationsHeld {
		t.Fatal(first, err)
	}
	stopped := read()
	if !stopped.compute || stopped.disk || stopped.full || stopped.observations != 1 || stopped.transitions != before.transitions+1 {
		t.Fatal("failed launch settlement", stopped)
	}
	if again, replayed, err := s.ObserveRuntime(ctx, cert, report); err != nil || !replayed || again != first || read() != stopped {
		t.Fatal("observation replay", err)
	}
	d, replayed, err := s.Delete(ctx, "operator", "project", c.MachineID, "delete")
	if err != nil || replayed {
		t.Fatal(err)
	}
	if _, err = s.AuthorizeDelete(ctx, cert, c.OperationID, c.SHA256()); err != nil {
		t.Fatal(err)
	}
	receipt := deleteReceipt(c, d, report)
	pending := read()
	interrupt(func(caller context.Context) error {
		r, replayed, err := s.CompleteDelete(caller, cert, receipt)
		if replayed || r != (DeletionCompletion{}) {
			return errors.New("uncommitted deletion returned")
		}
		return err
	})
	if got := read(); got != pending || !got.compute || got.disk || got.full || got.completed != 0 {
		t.Fatal("partial deletion", pending, got)
	}
	result, replayed, err := s.CompleteDelete(ctx, cert, receipt)
	if err != nil || replayed || !result.ResourcesReleased {
		t.Fatal(result, err)
	}
	final := read()
	if final.computeAt != stopped.computeAt || !final.compute || !final.disk || !final.full || final.completed != 1 || final.transitions != pending.transitions+2 {
		t.Fatal("delete settlement", final)
	}
	if again, replayed, err := s.CompleteDelete(ctx, cert, receipt); err != nil || !replayed || again != result || read() != final {
		t.Fatal("delete replay", err)
	}
	assertCapacityInvariant(t, db, ctx)
}
