//go:build integration

package machines

import (
	"context"
	"database/sql"
	"errors"
	"reflect"
	"testing"

	"github.com/shapehost/shapebox/internal/executiongrant"
)

func TestCheckpointTransitionDeliveryCommitConfirmation(t *testing.T) {
	s, db, ctx, cert, r := terminalTransitionFixture(t)
	c := r.Command
	for _, commit := range []bool{false, true, true} {
		fault := unconfirmedRelease(t, ctx, s, commit)
		if op, err := fault.SelectCheckpointTransition(ctx, cert, r.CheckpointID, c.SHA256()); !errors.Is(err, errReleaseCommit) || !reflect.ValueOf(op).IsZero() {
			t.Errorf("commit=%v unconfirmed command: %v", commit, err)
		}
		q, g, err := fault.PrepareCheckpointTransitionResume(ctx, cert, r.CheckpointID, c.SHA256())
		if !errors.Is(err, errReleaseCommit) || !reflect.ValueOf(q).IsZero() || !reflect.ValueOf(g).IsZero() {
			t.Errorf("commit=%v unconfirmed preparation: %v", commit, err)
		}
		var prepared bool
		if err = db.QueryRowContext(ctx, "SELECT preparation_request IS NOT NULL FROM checkpoint_transition_attempts WHERE operation_id=$1", c.OperationID).Scan(&prepared); err != nil || prepared != commit {
			t.Fatal("preparation", prepared, err)
		}
	}
	q, _, err := s.PrepareCheckpointTransitionResume(ctx, cert, r.CheckpointID, c.SHA256())
	if err != nil {
		t.Fatal(err)
	}
	e := transitionExecutionForTest(c, q)
	for _, commit := range []bool{false, true, true} {
		fault := unconfirmedRelease(t, ctx, s, commit)
		g, err := fault.AuthorizeCheckpointTransitionResume(ctx, cert, e)
		if !errors.Is(err, errReleaseCommit) || !reflect.ValueOf(g).IsZero() {
			t.Errorf("commit=%v unconfirmed grant: %v", commit, err)
		}
		want := 0
		if commit {
			want = 1
		}
		var count int
		if err = db.QueryRowContext(ctx, "SELECT count(*) FROM checkpoint_transition_execution_grants WHERE operation_id=$1", c.OperationID).Scan(&count); err != nil || count != want {
			t.Fatal("grant count", count, err)
		}
	}
	g, err := s.AuthorizeCheckpointTransitionResume(ctx, cert, e)
	if err != nil {
		t.Fatal(err)
	}
	for _, commit := range []bool{false, true} {
		fault := unconfirmedRelease(t, ctx, s, commit)
		if prior, found, err := fault.LookupCheckpointTransitionAuthorization(ctx, cert, e); !errors.Is(err, errReleaseCommit) || found || !reflect.ValueOf(prior).IsZero() {
			t.Errorf("commit=%v unconfirmed lookup: %v", commit, err)
		}
	}
	selected, err := s.SelectCheckpointTransition(ctx, cert, r.CheckpointID, c.SHA256())
	if err != nil || selected.Command.SHA256() != c.SHA256() {
		t.Fatal("command mismatch", err)
	}
	prior, found, err := s.LookupCheckpointTransitionAuthorization(ctx, cert, e)
	if err != nil || !found || !prior.Payload.IssuedAt.Equal(g.Payload.IssuedAt) || !prior.Payload.ExpiresAt.Equal(g.Payload.ExpiresAt) {
		t.Fatal("lookup changed the recorded interval", err)
	}
	launched := transitionLaunchResultForTest(c, e, g)
	got := snapshotCommitSequence(t, ctx, s, func(store *Store) (TransitionOperation, bool, error) {
		return store.CompleteCheckpointTransitionResume(ctx, cert, launched)
	}, func(committed bool) {
		var succeeded bool
		if err := db.QueryRowContext(ctx, "SELECT status='succeeded' FROM operations WHERE id=$1", c.OperationID).Scan(&succeeded); err != nil || succeeded != committed {
			t.Fatal("completion", succeeded, err)
		}
	})
	if got.Result == nil || got.Result.ExecutionSHA256 != e.SHA256() {
		t.Fatal("missing or changed confirmed transition result")
	}
}

func transitionAdmissionConfirmation[T any](t *testing.T, ctx context.Context, db *sql.DB, s *Store, do func(*Store) (T, bool, error)) {
	t.Helper()
	before := auditCount(t, ctx, db)
	snapshotCommitSequence(t, ctx, s, do, func(committed bool) {
		want := before
		if committed {
			want++
		}
		if got := auditCount(t, ctx, db); got != want {
			t.Fatalf("transition admission audits: got %d want %d", got, want)
		}
	})
}

func transitionDeliveryConfirmation[T any](t *testing.T, ctx context.Context, s *Store, do func(*Store) (T, executiongrant.Grant, error)) {
	t.Helper()
	for _, commit := range []bool{false, true} {
		execution, grant, err := do(unconfirmedRelease(t, ctx, s, commit))
		if !errors.Is(err, errReleaseCommit) || !reflect.ValueOf(execution).IsZero() || !reflect.ValueOf(grant).IsZero() {
			t.Fatalf("unconfirmed lifecycle delivery commit=%v: %v", commit, err)
		}
	}
}
