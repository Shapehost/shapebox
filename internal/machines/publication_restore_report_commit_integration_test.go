//go:build integration

package machines

import (
	"errors"
	"reflect"
	"testing"
)

func TestPublicationRestoreReportCommitConfirmation(t *testing.T) {
	s, db, cert, m, c := restoreFailureCommand(t)
	ctx := t.Context()
	for n := 1; n <= PublicationRestoreTerminalAttempts; n++ {
		report := PublicationRestoreFailureReport{Version: 1, OperationID: c.OperationID, CommandSHA256: c.SHA256(), AttemptID: restoreFailureAttempt(n), Class: "store_missing"}
		for _, commit := range []bool{false, true, true} {
			got, err := unconfirmedRelease(t, ctx, s, commit).ReportPublicationRestoreFailure(ctx, cert, report)
			if !errors.Is(err, errReleaseCommit) || got != (PublicationRestoreFailureState{}) {
				t.Errorf("attempt %d commit %t returned unconfirmed state %+v err %v", n, commit, got, err)
			}
			expected := n - 1
			if commit {
				expected++
			}
			var failures, reports int
			if err := db.QueryRowContext(ctx, `SELECT COALESCE(sum(terminal_failures),0),COALESCE(sum(reports),0) FROM publication_restore_failures WHERE operation_id=$1`, c.OperationID).Scan(&failures, &reports); err != nil || failures != expected || reports != expected {
				t.Fatal("inconsistent attempt count", failures, reports, err)
			}
			aborts := 0
			if expected == PublicationRestoreTerminalAttempts {
				aborts = 1
			}
			if restoreAbortCount(t, db, c.OperationID) != aborts || !restoreHoldsHeld(t, db, m.ID) {
				t.Fatal("unexpected abort or hold release")
			}
		}
		confirmed, err := s.ReportPublicationRestoreFailure(ctx, cert, report)
		want := PublicationRestoreFailureState{LastClass: report.Class, TerminalFailures: n}
		if n == PublicationRestoreTerminalAttempts {
			want.Terminal, want.TerminalClass = true, report.Class
		}
		if err != nil || confirmed != want {
			t.Fatal("confirmed replay", confirmed, err)
		}
		if !want.Terminal {
			continue
		}
		checkFrozen := func() {
			t.Helper()
			changed := report
			changed.Class = "helper"
			if _, err := s.ReportPublicationRestoreFailure(ctx, cert, changed); !errors.Is(err, ErrConflict) {
				t.Fatal("changed replay", err)
			}
			if got := reportRestoreFailure(t, s, cert, c, n+1, changed.Class); got != want {
				t.Fatal("later report", got)
			}
			if got, err := s.ReportPublicationRestoreFailure(ctx, cert, report); err != nil || got != want {
				t.Fatal("terminal replay", got, err)
			}
			var last string
			var reports int
			if err := db.QueryRowContext(ctx, `SELECT last_attempt_id,reports FROM publication_restore_failures WHERE operation_id=$1`, c.OperationID).Scan(&last, &reports); err != nil || last != report.AttemptID || reports != n || restoreAbortCount(t, db, c.OperationID) != 1 {
				t.Fatal("terminal record changed", last, reports, err)
			}
		}
		checkFrozen()
		releaseRestoreAbort(t, s, cert, c)
		checkFrozen()
	}
	if restoreHoldsHeld(t, db, m.ID) {
		t.Fatal("holds remain after abort receipt")
	}
}

func TestPublicationRestoreAbortCommitConfirmation(t *testing.T) {
	s, db, cert, m, c := restoreFailureCommand(t)
	ctx := t.Context()
	abort := snapshotCommitSequence(t, ctx, s, func(store *Store) (PublicationRestoreAbort, bool, error) {
		return store.AbortPublicationRestore(ctx, "operator", "project", m.ID, "user-abort")
	}, func(committed bool) {
		expected := 0
		if committed {
			expected = 1
		}
		if restoreAbortCount(t, db, c.OperationID) != expected || !restoreHoldsHeld(t, db, m.ID) {
			t.Fatal("request did not preserve holds")
		}
	})
	for _, commit := range []bool{false, true, true} {
		fault := unconfirmedRelease(t, ctx, s, commit)
		if got, err := fault.GetPublicationRestoreAbort(ctx, cert, c.OperationID, c.SHA256()); !errors.Is(err, errReleaseCommit) || got != nil {
			t.Error("abort lookup returned an unconfirmed intent", err)
		}
		if got, err := fault.DrainPublicationRestoreAbort(ctx, cert, abort.Abort); !errors.Is(err, errReleaseCommit) || !reflect.ValueOf(got).IsZero() {
			t.Error("unconfirmed drain result", err)
		}
		var drained bool
		if err := db.QueryRowContext(ctx, `SELECT drained_at IS NOT NULL FROM publication_restore_aborts WHERE operation_id=$1`, c.OperationID).Scan(&drained); err != nil || drained != commit || !restoreHoldsHeld(t, db, m.ID) {
			t.Fatal("drain state", drained, err)
		}
	}
	drained, err := s.DrainPublicationRestoreAbort(ctx, cert, abort.Abort)
	if err != nil || drained.State != "drained" {
		t.Fatal("drain replay", err)
	}
	for _, commit := range []bool{false, true} {
		fault := unconfirmedRelease(t, ctx, s, commit)
		if got, err := fault.AuthorizePublicationRestoreAbort(ctx, cert, abort.Abort); !errors.Is(err, errReleaseCommit) || !reflect.ValueOf(got).IsZero() {
			t.Error("unconfirmed abort grant", err)
		}
	}
	if _, err := s.AuthorizePublicationRestoreAbort(ctx, cert, abort.Abort); err != nil {
		t.Fatal(err)
	}
	receipt := publicationAbortTestReceipt(t, drained)
	for _, commit := range []bool{false, true, true} {
		got, err := unconfirmedRelease(t, ctx, s, commit).CompletePublicationRestoreAbort(ctx, cert, receipt)
		if !errors.Is(err, errReleaseCommit) || !reflect.ValueOf(got).IsZero() || restoreHoldsHeld(t, db, m.ID) == commit {
			t.Error("unconfirmed cleanup result or wrong holds", err)
		}
	}
	if got, err := s.CompletePublicationRestoreAbort(ctx, cert, receipt); err != nil || got.State != "released" {
		t.Fatal("completion replay", err)
	}
}
