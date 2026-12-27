//go:build integration

package machines

import (
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

// restoreFailureAttempt returns a distinct 32-hex attempt ID for n.
func restoreFailureAttempt(n int) string { return fmt.Sprintf("%032x", n+1) }

func reportRestoreFailure(t *testing.T, s *Store, cert *x509.Certificate, c *Command, n int, class string) PublicationRestoreFailureState {
	t.Helper()
	v, e := s.ReportPublicationRestoreFailure(t.Context(), cert, PublicationRestoreFailureReport{Version: 1, OperationID: c.OperationID, CommandSHA256: c.SHA256(), AttemptID: restoreFailureAttempt(n), Class: class})
	if e != nil {
		t.Fatalf("report %d %s: %v", n, class, e)
	}
	return v
}

// restoreFailureCommand admits a publication restore and returns its
// delivered, acknowledged command.
func restoreFailureCommand(t *testing.T) (*Store, *sql.DB, *x509.Certificate, Machine, *Command) {
	t.Helper()
	s, db, cert, m, c, _ := restoreFailureCommandWithBackend(t)
	return s, db, cert, m, c
}

func restoreFailureCommandWithBackend(t *testing.T) (*Store, *sql.DB, *x509.Certificate, Machine, *Command, PublicationBackend) {
	t.Helper()
	s, db, ctx, cert, _, p, backend := publicationRestoreFixture(t)
	m, _, e := s.RestorePublication(ctx, "operator", "project", p.ID, "restore", backend)
	if e != nil {
		t.Fatal(e)
	}
	c, e := s.NextCommand(ctx, cert)
	if e != nil || c == nil || c.OperationID != m.OperationID {
		t.Fatal("restore command", e)
	}
	if _, e = s.AckCommand(ctx, cert, c.OperationID, c.SHA256()); e != nil {
		t.Fatal(e)
	}
	return s, db, cert, m, c, backend
}

func restoreHoldsHeld(t *testing.T, db *sql.DB, machine string) bool {
	t.Helper()
	var held bool
	if e := db.QueryRowContext(t.Context(), `SELECT r.released_at IS NULL AND r.compute_released_at IS NULL AND f.released_at IS NULL FROM machine_reservations r JOIN publication_restore_references f ON f.machine_id=r.machine_id WHERE r.machine_id=$1`, machine).Scan(&held); e != nil {
		t.Fatal(e)
	}
	return held
}

func restoreAbortCount(t *testing.T, db *sql.DB, operation string) int {
	t.Helper()
	var n int
	if e := db.QueryRowContext(t.Context(), `SELECT count(*) FROM publication_restore_aborts WHERE operation_id=$1`, operation).Scan(&n); e != nil {
		t.Fatal(e)
	}
	return n
}

// releaseRestoreAbort runs the node's side of the abort: drain, grant, helper
// receipt, completion. It returns the completion and its receipt.
func releaseRestoreAbort(t *testing.T, s *Store, cert *x509.Certificate, c *Command) (PublicationRestoreAbort, hostruntime.PublicationImportAbortReceipt) {
	t.Helper()
	ctx := t.Context()
	a, e := s.GetPublicationRestoreAbort(ctx, cert, c.OperationID, c.SHA256())
	if e != nil || a == nil || a.State != "requested" {
		t.Fatal("abort get", a, e)
	}
	drained, e := s.DrainPublicationRestoreAbort(ctx, cert, a.Abort)
	if e != nil || drained.State != "drained" {
		t.Fatal("drain", e)
	}
	if _, e = s.AuthorizePublicationRestoreAbort(ctx, cert, a.Abort); e != nil {
		t.Fatal("grant", e)
	}
	receipt := publicationAbortTestReceipt(t, drained)
	released, e := s.CompletePublicationRestoreAbort(ctx, cert, receipt)
	if e != nil || released.State != "released" {
		t.Fatal("complete", e)
	}
	return released, receipt
}

// SNP-56 (a): for each terminal class, four counted failures keep the restore
// held with no abort; the fifth records the terminal class and requests the
// ordinary abort; a sixth changes nothing. The node's abort then releases
// every restore hold and settles the operation as failed with the class, and
// a replayed completion is idempotent.
func TestPublicationRestoreTerminalFailureReleasesThroughAbort(t *testing.T) {
	for _, class := range PublicationRestoreTerminalClasses {
		t.Run(class, func(t *testing.T) {
			s, db, cert, m, c := restoreFailureCommand(t)
			ctx := t.Context()
			for n := 1; n < PublicationRestoreTerminalAttempts; n++ {
				v := reportRestoreFailure(t, s, cert, c, n, class)
				if v.Terminal || v.TerminalFailures != n || v.LastClass != class || v.TerminalClass != "" {
					t.Fatalf("report %d: %+v", n, v)
				}
				if restoreAbortCount(t, db, c.OperationID) != 0 || !restoreHoldsHeld(t, db, m.ID) {
					t.Fatalf("report %d aborted or released early", n)
				}
			}
			view, e := s.SnapshotRecovery(ctx, "operator", "project", PublicationBackend{})
			if e != nil || len(view.Restores) != 1 || view.Restores[0].State != "pending" || view.Restores[0].Failure == nil || view.Restores[0].Failure.TerminalFailures != 4 || view.Restores[0].Failure.Terminal || !view.Restores[0].Actions["abort"].Eligible {
				t.Fatal("view before terminal", view.Restores, e)
			}
			v := reportRestoreFailure(t, s, cert, c, PublicationRestoreTerminalAttempts, class)
			if !v.Terminal || v.TerminalFailures != PublicationRestoreTerminalAttempts || v.TerminalClass != class {
				t.Fatalf("fifth report %+v", v)
			}
			var abortOp, key, status string
			if e = db.QueryRowContext(ctx, `SELECT f.abort_operation_id,o.idempotency_key,o.status FROM publication_restore_failures f JOIN publication_restore_aborts a ON a.operation_id=f.operation_id AND a.abort_operation_id=f.abort_operation_id JOIN operations o ON o.id=a.abort_operation_id WHERE f.operation_id=$1 AND f.terminal_class=$2 AND a.drained_at IS NULL`, c.OperationID, class).Scan(&abortOp, &key, &status); e != nil || key != "publication-restore-terminal:"+c.OperationID || status != "pending" {
				t.Fatal("terminal abort request", key, status, e)
			}
			var audited int
			if e = db.QueryRowContext(ctx, `SELECT count(*) FROM audit_events WHERE action='publication.restore.failed' AND actor_kind='node' AND target_id=$1 AND operation_id=$2 AND details->>'class'=$3 AND details->>'restore_operation_id'=$4`, m.ID, abortOp, class, c.OperationID).Scan(&audited); e != nil || audited != 1 {
				t.Fatal("audit", audited, e)
			}
			if !restoreHoldsHeld(t, db, m.ID) {
				t.Fatal("terminal report released holds itself")
			}
			// The terminal record is immutable for any writer.
			for _, q := range []string{`UPDATE publication_restore_failures SET reports=reports+1 WHERE operation_id=$1`, `UPDATE publication_restore_failures SET last_class='timeout' WHERE operation_id=$1`} {
				if _, e = db.ExecContext(ctx, q, c.OperationID); e == nil || !strings.Contains(e.Error(), "recorded once") {
					t.Fatal("terminal record changed", q, e)
				}
			}
			// A sixth failure (a node that imported once more) changes nothing.
			if v = reportRestoreFailure(t, s, cert, c, PublicationRestoreTerminalAttempts+1, class); !v.Terminal || v.TerminalFailures != PublicationRestoreTerminalAttempts || restoreAbortCount(t, db, c.OperationID) != 1 {
				t.Fatalf("sixth report %+v", v)
			}
			// The user abort is refused: one abort owns the restore.
			if _, _, e = s.AbortPublicationRestore(ctx, "operator", "project", m.ID, "user-abort"); !errors.Is(e, ErrConflict) {
				t.Fatal("user abort after terminal", e)
			}
			counts, e := s.ObservabilitySnapshot(ctx)
			if e != nil || counts.PublicationRestoreTerminalUnreleased != 1 || stateCount(counts.PublicationRestoreTerminalFailuresRecent, class) != 1 {
				t.Fatal("observability before release", counts.PublicationRestoreTerminalUnreleased, counts.PublicationRestoreTerminalFailuresRecent, e)
			}
			if view, e = s.SnapshotRecovery(ctx, "operator", "project", PublicationBackend{}); e != nil || view.Restores[0].State != "failed_releasing" || !view.Restores[0].Failure.Terminal || view.Restores[0].Failure.TerminalClass != class || view.Restores[0].Actions["abort"].Eligible {
				t.Fatal("view while releasing", view.Restores, e)
			}
			var stagingMiB, remoteMiB int64
			if e = db.QueryRowContext(ctx, `SELECT f.staging_mib, p.remote_mib
				FROM publication_restore_references f
				JOIN snapshot_publication_reservations p ON p.publication_id=f.publication_id
				WHERE f.operation_id=$1 AND f.publication_id=$2 AND f.released_at IS NULL
				AND p.remote_released_at IS NULL`, c.OperationID, c.PublicationRestore.PublicationID).Scan(&stagingMiB, &remoteMiB); e != nil || stagingMiB <= 0 || remoteMiB <= 0 {
				t.Fatal("expected restore staging and remote publication charges", e)
			}
			before := counts.Reserved
			first, receipt := releaseRestoreAbort(t, s, cert, c)
			replay, e := s.CompletePublicationRestoreAbort(ctx, cert, receipt)
			if e != nil || replay.State != "released" || first.ReleasedAt == nil || replay.ReleasedAt == nil || !replay.ReleasedAt.Equal(*first.ReleasedAt) {
				t.Fatal("completion replay", e)
			}
			if restoreHoldsHeld(t, db, m.ID) {
				t.Fatal("holds not released")
			}
			// CKP-38: full release ends the disk charge through released_at.
			var released bool
			if e = db.QueryRowContext(ctx, `SELECT r.released_at=$2 AND r.compute_released_at=$2
				AND r.disk_released_at IS NULL AND f.released_at=$2 AND m.observed_state='deleted'
				AND p.remote_released_at IS NULL AND p.remote_mib=$3
				FROM machine_reservations r
				JOIN publication_restore_references f ON f.machine_id=r.machine_id
				JOIN machines m ON m.id=r.machine_id
				JOIN snapshot_publication_reservations p ON p.publication_id=f.publication_id
				WHERE r.machine_id=$1 AND f.publication_id=$4`, m.ID, *first.ReleasedAt, remoteMiB, c.PublicationRestore.PublicationID).Scan(&released); e != nil || !released {
				t.Fatal("terminal accounting", e)
			}
			var observed []byte
			if e = db.QueryRowContext(ctx, `SELECT status,observed_state FROM operations WHERE id=$1`, c.OperationID).Scan(&status, &observed); e != nil || status != "failed" {
				t.Fatal("restore operation", status, e)
			}
			var settled struct {
				State   string                            `json:"state"`
				Failure PublicationRestoreTerminalFailure `json:"failure"`
			}
			if json.Unmarshal(observed, &settled) != nil || settled.State != "released" || settled.Failure != (PublicationRestoreTerminalFailure{Class: class, Attempts: PublicationRestoreTerminalAttempts}) {
				t.Fatal("typed failure", string(observed))
			}
			if e = db.QueryRowContext(ctx, `SELECT status FROM operations WHERE id=$1`, abortOp).Scan(&status); e != nil || status != "succeeded" {
				t.Fatal("abort operation", status, e)
			}
			var reason, failureClass string
			if e = db.QueryRowContext(ctx, `SELECT payload->>'reason',payload->>'failure_class' FROM outbox_events WHERE operation_id=$1 AND event_type='machine.runtime_observed'`, abortOp).Scan(&reason, &failureClass); e != nil || reason != "publication_import_failed" || failureClass != class {
				t.Fatal("observation", reason, failureClass, e)
			}
			if view, e = s.SnapshotRecovery(ctx, "operator", "project", PublicationBackend{}); e != nil || view.Restores[0].State != "failed" || view.Restores[0].ReferenceHeld {
				t.Fatal("view after release", view.Restores, e)
			}
			if counts, e = s.ObservabilitySnapshot(ctx); e != nil || counts.PublicationRestoreTerminalUnreleased != 0 || stateCount(counts.PublicationRestoreTerminalFailuresRecent, class) != 1 {
				t.Fatal("observability after release", e)
			}
			if before.DiskMiB-counts.Reserved.DiskMiB != c.ReservedDiskMiB+stagingMiB ||
				before.VCPUs-counts.Reserved.VCPUs != c.ReservedVCPUs || before.MemoryMiB-counts.Reserved.MemoryMiB != c.ReservedMemoryMiB {
				t.Fatalf("restore reservation delta after replay: before %+v after %+v", before, counts.Reserved)
			}
			// A late report after the release is answered with the record.
			if v = reportRestoreFailure(t, s, cert, c, 99, class); !v.Terminal {
				t.Fatal("late report", v)
			}
		})
	}
}

func stateCount(counts []StateCount, state string) int64 {
	for _, c := range counts {
		if c.State == state {
			return c.Count
		}
	}
	return -1
}

// The worker reports a lost Seal reply and then a conflicting lookup as
// separate helper failures. Exercise the store side of that recovery, losing
// the database acknowledgements for the first report and eventual start.
func TestPublicationRestoreHelperFailureLostCommitThenRunning(t *testing.T) {
	s, db, cert, m, c, backend := restoreFailureCommandWithBackend(t)
	ctx := t.Context()
	// Mirror the worker fixture one counted failure below automatic abort.
	const prior = PublicationRestoreTerminalAttempts - 1
	for i := 1; i <= prior; i++ {
		if got := reportRestoreFailure(t, s, cert, c, i, "store_missing"); got.Terminal || got.TerminalFailures != i {
			t.Fatal("prior failure", i, got)
		}
	}
	for _, scope := range []string{executiongrant.PublicationRestoreBeginScope, executiongrant.PublicationRestoreWriteScope, executiongrant.PublicationRestoreSealScope} {
		if _, err := s.AuthorizePublicationRestore(ctx, cert, c.OperationID, c.SHA256(), scope, backend); err != nil {
			t.Fatal(scope, err)
		}
	}
	check := func(attempts int, running bool) time.Time {
		t.Helper()
		var reports int
		var nonterminal, charged bool
		var released sql.NullTime
		var status string
		err := db.QueryRowContext(ctx, `SELECT f.reports,
			f.last_class='helper' AND f.last_attempt_id=$3 AND f.terminal_failures=$5
				AND f.terminal_at IS NULL AND f.abort_operation_id IS NULL,
			r.released_at IS NULL AND r.compute_released_at IS NULL AND r.disk_released_at IS NULL
				AND r.disk_mib=$6 AND ref.staging_mib=$7 AND p.remote_released_at IS NULL AND p.remote_mib>0,
			ref.released_at, o.status
			FROM publication_restore_failures f
			JOIN operations o ON o.id=f.operation_id
			JOIN publication_restore_references ref ON ref.operation_id=f.operation_id AND ref.machine_id=f.machine_id
			JOIN machine_reservations r ON r.machine_id=f.machine_id
			JOIN snapshot_publication_reservations p ON p.publication_id=ref.publication_id
			WHERE f.operation_id=$1 AND f.machine_id=$2 AND ref.publication_id=$4`,
			c.OperationID, m.ID, restoreFailureAttempt(prior+attempts), c.PublicationRestore.PublicationID, prior, c.ReservedDiskMiB, PublicationStagingMiB).
			Scan(&reports, &nonterminal, &charged, &released, &status)
		if err != nil || reports != prior+attempts || !nonterminal || !charged || released.Valid != running || restoreAbortCount(t, db, c.OperationID) != 0 {
			t.Fatal("restore accounting", reports, nonterminal, charged, released.Valid, err)
		}
		if (running && status != "succeeded") || (!running && status != "pending" && status != "running") {
			t.Fatal("restore operation", status)
		}
		return released.Time
	}
	report := PublicationRestoreFailureReport{Version: 1, OperationID: c.OperationID, CommandSHA256: c.SHA256(), AttemptID: restoreFailureAttempt(prior + 1), Class: "helper"}
	if got, err := unconfirmedRelease(t, ctx, s, true).ReportPublicationRestoreFailure(ctx, cert, report); !errors.Is(err, errReleaseCommit) || got != (PublicationRestoreFailureState{}) {
		t.Fatal("unconfirmed helper report", got, err)
	}
	check(1, false)
	for _, n := range []int{1, 2} {
		if got := reportRestoreFailure(t, s, cert, c, prior+n, "helper"); got != (PublicationRestoreFailureState{LastClass: "helper", TerminalFailures: prior}) {
			t.Fatal("helper report", n, got)
		}
		check(n, false)
	}

	// Once the worker recovers the matching prepared pair it needs a fresh
	// start grant. An applied observation proving startup releases the import hold.
	if _, err := s.AuthorizeStart(ctx, cert, c.OperationID, c.SHA256()); err != nil {
		t.Fatal("start after helper recovery", err)
	}
	check(2, false)
	running := runtimeReport(*c, "running", true)
	if got, replay, err := unconfirmedRelease(t, ctx, s, true).ObserveRuntime(ctx, cert, running); !errors.Is(err, errReleaseCommit) || replay || got != (ObservationReceipt{}) {
		t.Fatal("unconfirmed start", got, replay, err)
	}
	released := check(2, true)
	if got, replay, err := s.ObserveRuntime(ctx, cert, running); err != nil || !replay || !got.Applied {
		t.Fatal("start replay", got, replay, err)
	}
	report.AttemptID = restoreFailureAttempt(prior + 3)
	if _, err := s.ReportPublicationRestoreFailure(ctx, cert, report); !errors.Is(err, ErrConflict) {
		t.Fatal("fresh failure after start", err)
	}
	if !check(2, true).Equal(released) {
		t.Fatal("replay changed import release time")
	}
}

// Only integrity_mismatch and store_missing count. Every other class is
// recorded as the last class and neither counts nor resets; the class that
// completes the count is the terminal class. A replayed attempt changes
// nothing, and the same attempt with another class is refused.
func TestPublicationRestoreFailureMixedClassesAndReplay(t *testing.T) {
	s, db, cert, m, c := restoreFailureCommand(t)
	ctx := t.Context()
	steps := []struct {
		class   string
		counted int
	}{{"integrity_mismatch", 1}, {"store_unreadable", 1}, {"store_missing", 2}, {"backend_unavailable", 2}, {"timeout", 2}, {"integrity_mismatch", 3}, {"helper", 3}, {"authority", 3}, {"control_plane", 3}, {"canceled", 3}, {"internal", 3}, {"journal", 3}, {"abort", 3}, {"store_missing", 4}, {"backend_unavailable", 4}}
	for i, step := range steps {
		v := reportRestoreFailure(t, s, cert, c, i, step.class)
		if v.TerminalFailures != step.counted || v.Terminal || v.LastClass != step.class {
			t.Fatalf("step %d %s: %+v", i, step.class, v)
		}
	}
	last := len(steps) - 1
	if v := reportRestoreFailure(t, s, cert, c, last, "backend_unavailable"); v.TerminalFailures != 4 || v.Terminal {
		t.Fatal("replay counted", v)
	}
	if _, e := s.ReportPublicationRestoreFailure(ctx, cert, PublicationRestoreFailureReport{Version: 1, OperationID: c.OperationID, CommandSHA256: c.SHA256(), AttemptID: restoreFailureAttempt(last), Class: "integrity_mismatch"}); !errors.Is(e, ErrConflict) {
		t.Fatal("changed replay", e)
	}
	var reports int
	if e := db.QueryRowContext(ctx, `SELECT reports FROM publication_restore_failures WHERE operation_id=$1`, c.OperationID).Scan(&reports); e != nil || reports != len(steps) {
		t.Fatal("reports", reports, e)
	}
	if restoreAbortCount(t, db, c.OperationID) != 0 {
		t.Fatal("aborted before five counted failures")
	}
	// The table bounds the count and pins identity and history.
	for _, q := range []string{
		`UPDATE publication_restore_failures SET terminal_failures=6 WHERE operation_id=$1`,
		`UPDATE publication_restore_failures SET terminal_failures=5 WHERE operation_id=$1`,
		`UPDATE publication_restore_failures SET terminal_class='store_missing',terminal_at=last_reported_at WHERE operation_id=$1`,
		`UPDATE publication_restore_failures SET reports=reports-1 WHERE operation_id=$1`,
		`UPDATE publication_restore_failures SET first_reported_at=first_reported_at-interval '1 second' WHERE operation_id=$1`,
		`UPDATE publication_restore_failures SET last_class='secret text' WHERE operation_id=$1`,
	} {
		if _, e := db.ExecContext(ctx, q, c.OperationID); e == nil {
			t.Fatal("bound not enforced", q)
		}
	}
	v := reportRestoreFailure(t, s, cert, c, 100, "store_missing")
	if !v.Terminal || v.TerminalClass != "store_missing" || v.TerminalFailures != 5 || restoreAbortCount(t, db, c.OperationID) != 1 || !restoreHoldsHeld(t, db, m.ID) {
		t.Fatal("terminal", v)
	}
	for _, bad := range []PublicationRestoreFailureReport{
		{Version: 2, OperationID: c.OperationID, CommandSHA256: c.SHA256(), AttemptID: restoreFailureAttempt(200), Class: "store_missing"},
		{Version: 1, OperationID: c.OperationID, CommandSHA256: c.SHA256(), AttemptID: "short", Class: "store_missing"},
		{Version: 1, OperationID: c.OperationID, CommandSHA256: c.SHA256(), AttemptID: restoreFailureAttempt(201), Class: "s3 GET projects/x: 500"},
		{Version: 1, OperationID: "bad", CommandSHA256: c.SHA256(), AttemptID: restoreFailureAttempt(202), Class: "store_missing"},
	} {
		if _, e := s.ReportPublicationRestoreFailure(ctx, cert, bad); !errors.Is(e, ErrInvalid) {
			t.Fatal("invalid report accepted", bad, e)
		}
	}
	if _, e := s.ReportPublicationRestoreFailure(ctx, cert, PublicationRestoreFailureReport{Version: 1, OperationID: c.OperationID, CommandSHA256: strings.Repeat("0", 64), AttemptID: restoreFailureAttempt(203), Class: "store_missing"}); !errors.Is(e, ErrConflict) {
		t.Fatal("other command hash", e)
	}
}

// A user abort owns the restore: reports after it neither count nor request
// a second abort, and its completion stays canceled. Reports for a command
// that is not a publication restore are refused.
func TestPublicationRestoreFailureAfterUserAbort(t *testing.T) {
	s, db, cert, m, c := restoreFailureCommand(t)
	ctx := t.Context()
	for n := 1; n < PublicationRestoreTerminalAttempts; n++ {
		reportRestoreFailure(t, s, cert, c, n, "integrity_mismatch")
	}
	if _, _, e := s.AbortPublicationRestore(ctx, "operator", "project", m.ID, "user-abort"); e != nil {
		t.Fatal(e)
	}
	for n := PublicationRestoreTerminalAttempts; n < PublicationRestoreTerminalAttempts+3; n++ {
		if v := reportRestoreFailure(t, s, cert, c, n, "integrity_mismatch"); v.Terminal || v.TerminalFailures != 4 {
			t.Fatal("counted after user abort", v)
		}
	}
	if restoreAbortCount(t, db, c.OperationID) != 1 {
		t.Fatal("second abort")
	}
	releaseRestoreAbort(t, s, cert, c)
	var status string
	if e := db.QueryRowContext(ctx, `SELECT status FROM operations WHERE id=$1`, c.OperationID).Scan(&status); e != nil || status != "canceled" {
		t.Fatal("user abort settled as", status, e)
	}
	if view, e := s.SnapshotRecovery(ctx, "operator", "project", PublicationBackend{}); e != nil || len(view.Restores) != 1 || view.Restores[0].State != "aborted" || view.Restores[0].Failure == nil || view.Restores[0].Failure.Terminal {
		t.Fatal("view", view.Restores, e)
	}
	// The released abort still owns this restore. Keep the aggregate and
	// every immutable attempt when another failure arrives.
	want := PublicationRestoreFailureState{LastClass: "integrity_mismatch", TerminalFailures: 4}
	if got := reportRestoreFailure(t, s, cert, c, 300, "store_missing"); got != want {
		t.Fatal("late failure changed state", got)
	}
	var reports int
	var last, history string
	if err := db.QueryRowContext(ctx, `SELECT f.reports,f.last_attempt_id,string_agg(a.attempt_id || ':' || a.class, ',' ORDER BY a.attempt_id)
 FROM publication_restore_failures f JOIN publication_restore_attempts a USING(operation_id)
 WHERE f.operation_id=$1 GROUP BY f.reports,f.last_attempt_id`, c.OperationID).Scan(&reports, &last, &history); err != nil {
		t.Fatal(err)
	}
	var expected []string
	for n := 1; n <= 4; n++ {
		expected = append(expected, restoreFailureAttempt(n)+":integrity_mismatch")
	}
	if reports != 4 || last != restoreFailureAttempt(4) || history != strings.Join(expected, ",") {
		t.Fatal("changed attempt history", reports, last, history)
	}
}

func TestPublicationRestoreFailureAfterUserAbortWithoutHistory(t *testing.T) {
	s, db, cert, m, c := restoreFailureCommand(t)
	if _, _, err := s.AbortPublicationRestore(t.Context(), "operator", "project", m.ID, "user-abort"); err != nil {
		t.Fatal(err)
	}
	releaseRestoreAbort(t, s, cert, c)
	if got := reportRestoreFailure(t, s, cert, c, 300, "store_missing"); got != (PublicationRestoreFailureState{}) {
		t.Fatal("late failure counted", got)
	}
	var recorded bool
	if err := db.QueryRowContext(t.Context(), `SELECT EXISTS(SELECT 1 FROM publication_restore_failures WHERE operation_id=$1) OR EXISTS(SELECT 1 FROM publication_restore_attempts WHERE operation_id=$1)`, c.OperationID).Scan(&recorded); err != nil || recorded {
		t.Fatal("recorded after released abort", recorded, err)
	}
}

// The fifth counted failure and a user abort race: exactly one abort is
// recorded and it releases once. Either the user wins (the report then
// answers unchanged and the restore is canceled) or the report wins (the
// user is refused and the restore fails with the class).
func TestPublicationRestoreTerminalFailureRacesUserAbort(t *testing.T) {
	for round := range 6 {
		t.Run(fmt.Sprint(round), func(t *testing.T) {
			s, db, cert, m, c := restoreFailureCommand(t)
			ctx := t.Context()
			for n := 1; n < PublicationRestoreTerminalAttempts; n++ {
				reportRestoreFailure(t, s, cert, c, n, "store_missing")
			}
			var wg sync.WaitGroup
			var report PublicationRestoreFailureState
			var reportErr, userErr error
			start := make(chan struct{})
			wg.Add(2)
			go func() {
				defer wg.Done()
				<-start
				report, reportErr = s.ReportPublicationRestoreFailure(ctx, cert, PublicationRestoreFailureReport{Version: 1, OperationID: c.OperationID, CommandSHA256: c.SHA256(), AttemptID: restoreFailureAttempt(50), Class: "store_missing"})
			}()
			go func() {
				defer wg.Done()
				<-start
				_, _, userErr = s.AbortPublicationRestore(ctx, "operator", "project", m.ID, "user-abort")
			}()
			close(start)
			wg.Wait()
			if reportErr != nil {
				t.Fatal("report", reportErr)
			}
			want := "canceled"
			switch {
			case report.Terminal && errors.Is(userErr, ErrConflict):
				want = "failed"
			case !report.Terminal && userErr == nil && report.TerminalFailures == 4:
			default:
				t.Fatalf("race outcome: report %+v user %v", report, userErr)
			}
			if restoreAbortCount(t, db, c.OperationID) != 1 {
				t.Fatal("abort count")
			}
			releaseRestoreAbort(t, s, cert, c)
			var status string
			if e := db.QueryRowContext(ctx, `SELECT status FROM operations WHERE id=$1`, c.OperationID).Scan(&status); e != nil || status != want {
				t.Fatal("settled", status, want, e)
			}
			if restoreHoldsHeld(t, db, m.ID) {
				t.Fatal("holds kept")
			}
		})
	}
}

// A report for a reboot-fenced machine is refused before any row is written;
// once the fence is gone it counts, until the restore is no longer unstarted.
func TestPublicationRestoreFailureRebootFenced(t *testing.T) {
	s, db, cert, m, c := restoreFailureCommand(t)
	ctx := t.Context()
	release := fencePublicationSource(t, db, ctx, c.NodeID, "project", m.ID)
	if _, e := s.ReportPublicationRestoreFailure(ctx, cert, PublicationRestoreFailureReport{Version: 1, OperationID: c.OperationID, CommandSHA256: c.SHA256(), AttemptID: restoreFailureAttempt(1), Class: "store_missing"}); !errors.Is(e, ErrConflict) {
		t.Fatal("fenced machine counted", e)
	}
	var rows int
	if e := db.QueryRowContext(ctx, `SELECT count(*) FROM publication_restore_failures`).Scan(&rows); e != nil || rows != 0 {
		t.Fatal("fenced report wrote", rows, e)
	}
	release()
	if v := reportRestoreFailure(t, s, cert, c, 2, "store_missing"); v.TerminalFailures != 1 {
		t.Fatal("after fence", v)
	}
	// A restore that is no longer unstarted (here its reference is gone) is
	// refused: only an unstarted restore can be counted or aborted.
	if _, e := db.ExecContext(ctx, `UPDATE publication_restore_references SET released_at=clock_timestamp() WHERE operation_id=$1`, c.OperationID); e != nil {
		t.Fatal(e)
	}
	if _, e := s.ReportPublicationRestoreFailure(ctx, cert, PublicationRestoreFailureReport{Version: 1, OperationID: c.OperationID, CommandSHA256: c.SHA256(), AttemptID: restoreFailureAttempt(3), Class: "store_missing"}); !errors.Is(e, ErrConflict) {
		t.Fatal("started restore counted", e)
	}
}

func TestPublicationRestoreDelayedFailures(t *testing.T) {
	s, db, cert, m, c := restoreFailureCommand(t)
	ctx := t.Context()
	key := publicationRestoreTerminalKey(c.OperationID)
	// Occupy the derived key with a different project-local request.
	if _, err := db.ExecContext(ctx, `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state)
 VALUES(repeat('9',32),'project','machine.restore.abort',$1,decode(repeat('ff',32),'hex'),'{"machine_id":"other"}')`, key); err != nil {
		t.Fatal(err)
	}
	reportRestoreFailure(t, s, cert, c, 1, "store_missing")
	reportRestoreFailure(t, s, cert, c, 2, "integrity_mismatch")
	want := reportRestoreFailure(t, s, cert, c, 3, "timeout")
	reopened := NewStore(db)
	for _, n := range []int{1, 2, 1, 2, 3} {
		class := []string{"", "store_missing", "integrity_mismatch", "timeout"}[n]
		if got := reportRestoreFailure(t, reopened, cert, c, n, class); got != want || got.TerminalFailures != 2 || got.Terminal {
			t.Fatal("delayed replay changed count", got)
		}
	}
	if _, err := s.ReportPublicationRestoreFailure(ctx, cert, PublicationRestoreFailureReport{Version: 1, OperationID: c.OperationID, CommandSHA256: c.SHA256(), AttemptID: restoreFailureAttempt(1), Class: "timeout"}); !errors.Is(err, ErrConflict) {
		t.Fatal("changed delayed replay", err)
	}
	for n := 4; n <= 6; n++ {
		v := reportRestoreFailure(t, s, cert, c, n, "store_missing")
		if v.TerminalFailures != n-1 || v.Terminal != (n == 6) || !restoreHoldsHeld(t, db, m.ID) {
			t.Fatal(n, v)
		}
	}
	var exact bool
	if err := db.QueryRowContext(ctx, `SELECT f.reports=6 AND (SELECT count(*) FROM publication_restore_attempts WHERE operation_id=f.operation_id)=6
 AND o.idempotency_key=$2||':'||o.id AND EXISTS(SELECT FROM operations WHERE id=repeat('9',32) AND idempotency_key=$2 AND status='pending')
 FROM publication_restore_failures f JOIN operations o ON f.abort_operation_id=o.id WHERE f.operation_id=$1`, c.OperationID, key).Scan(&exact); err != nil || !exact || restoreAbortCount(t, db, c.OperationID) != 1 {
		t.Fatal("attempt history or fallback", err)
	}
	releaseRestoreAbort(t, s, cert, c)
	if err := db.QueryRowContext(ctx, `SELECT r.released_at IS NOT NULL AND r.compute_released_at IS NOT NULL
 AND f.released_at IS NOT NULL AND o.status='failed'
 FROM machine_reservations r JOIN publication_restore_references f USING(machine_id)
 JOIN operations o ON o.id=f.operation_id WHERE r.machine_id=$1 AND f.operation_id=$2`, m.ID, c.OperationID).Scan(&exact); err != nil || !exact {
		t.Fatal("release missing", err)
	}
}
