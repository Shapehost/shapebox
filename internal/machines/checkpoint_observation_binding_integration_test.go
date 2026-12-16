//go:build integration

package machines

import (
	"context"
	"crypto/x509"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// The command acknowledgement can exist before the dedicated resume receipt
// supplies the first authoritative runtime observation.
func TestCheckpointObservationBeforeCompletion(t *testing.T) {
	t.Run("ordinary", func(t *testing.T) {
		s, db, ctx, cert, start, _ := execStoreFixture(t)
		c, result := collectionResumeAttempt(t, s, ctx, cert, start, "resume", nil)
		checkEarlyObservation(t, s, db, ctx, cert, c, result.Status, result.Command.IssuedAt, func() error {
			_, _, err := s.CompleteResume(ctx, cert, result)
			return err
		})
	})
	t.Run("transition", func(t *testing.T) {
		s, db, ctx, cert, op := terminalTransitionFixture(t)
		c := op.Command
		q, _, err := s.prepareTransitionResume(ctx, cert, op.CheckpointID, c.SHA256())
		if err != nil {
			t.Fatal(err)
		}
		exec := transitionExecutionForTest(c, q)
		grant, err := s.authorizeTransitionResume(ctx, cert, exec)
		if err != nil {
			t.Fatal(err)
		}
		result := transitionLaunchResultForTest(c, exec, grant)
		checkEarlyObservation(t, s, db, ctx, cert, c, result.Status, result.Command.IssuedAt, func() error {
			_, _, err := s.completeTransitionResume(ctx, cert, result)
			return err
		})
	})
}

func checkEarlyObservation(t *testing.T, s *Store, db *sql.DB, ctx context.Context, cert *x509.Certificate, c Command, status hostruntime.PersistentStatus, issued time.Time, complete func() error) {
	t.Helper()
	state := func() (string, int64, int) {
		t.Helper()
		var status string
		var revision int64
		var rows int
		if err := db.QueryRowContext(ctx, `SELECT status, revision, (SELECT count(*) FROM machine_runtime_observations WHERE operation_id=$1) FROM operations WHERE id=$1`, c.OperationID).Scan(&status, &revision, &rows); err != nil {
			t.Fatal(err)
		}
		return status, revision, rows
	}
	before, rev, count := state()
	if count != 0 || before == "succeeded" {
		t.Fatal("expected incomplete resume without observations", before, count)
	}
	good := runtimeReport(c, "running", true)
	good.Status = status
	bad := good
	bad.Status.GuestBootID = "abcdefff-1111-2222-3333-444455556666"
	bad.Status.Evidence.GuestBootID = bad.Status.GuestBootID
	wrongProfile := good
	wrongProfile.Status.ProfileSHA256 = strings.Repeat("9", 64)
	stale := good
	stale.Status.StartedAt = issued.Add(-time.Nanosecond)
	shifted := good
	shifted.Status.StartedAt = status.StartedAt.Add(time.Nanosecond)
	reserved := good
	reserved.ReportKey = c.OperationID
	stopped := good
	stoppedAt := status.StartedAt.Add(time.Nanosecond)
	stopped.Status.State, stopped.Status.StoppedAt, stopped.Status.Evidence.CleanupVerified = "stopped", &stoppedAt, true
	bootless := stopped
	bootless.Status.GuestBootID = ""
	bootless.Status.Evidence = hostruntime.Evidence{CleanupVerified: true}
	refused := func(name string, report RuntimeObservation) {
		t.Helper()
		if !report.Status.ValidObservation() {
			t.Fatal(name, "invalid fixture")
		}
		if _, replay, err := s.ObserveRuntime(ctx, cert, report); !errors.Is(err, ErrConflict) || replay {
			t.Errorf("%s: expected conflict, got %v, replay=%v", name, err, replay)
		}
	}
	refused("early running", good)
	refused("early stopped", stopped)
	refused("reserved key", reserved)
	refused("different startup", shifted)
	if current, revision, rows := state(); current != before || revision != rev || rows != 0 {
		t.Fatal("early observation changed operation or history", current, revision, rows)
	}
	if err := complete(); err != nil {
		t.Fatal("dedicated completion", err)
	}
	if current, _, rows := state(); current != "succeeded" || rows != 1 {
		t.Fatal("dedicated completion missing", current, rows)
	}
	refused("reboot", bad)
	refused("profile", wrongProfile)
	refused("stale", stale)
	refused("different startup", shifted)
	refused("bootless cleanup", bootless)
	for _, wantReplay := range []bool{false, true} {
		receipt, replay, err := s.ObserveRuntime(ctx, cert, stopped)
		if err != nil || replay != wantReplay || !receipt.Applied || receipt.ObservedState != "stopped" {
			t.Fatal("retry after completion", receipt, replay, err)
		}
	}
	if current, _, rows := state(); current != "succeeded" || rows != 2 {
		t.Fatal("unexpected observation history", current, rows)
	}
}
