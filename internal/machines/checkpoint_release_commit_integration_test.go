//go:build integration

package machines

import (
	"context"
	"errors"
	"reflect"
	"testing"
)

// Exercise the original completion, an uncertain commit and a replay whose
// acknowledgement is also lost. Only a confirmed exact retry may expose
// the receipt. Each call uses the same identity and request payload.
func checkpointReleaseCommit[T any](t *testing.T, ctx context.Context, s *Store, inject bool, operation string, complete func(*Store) (T, bool, error)) T {
	t.Helper()
	return checkpointCommitStatus(t, ctx, s, inject, operation, "succeeded", complete)
}

func checkpointCommitStatus[T any](t *testing.T, ctx context.Context, s *Store, inject bool, operation, status string, complete func(*Store) (T, bool, error)) T {
	t.Helper()
	assertCommitted := func(want bool) {
		t.Helper()
		var matched bool
		var events int
		err := s.db.QueryRowContext(ctx, `SELECT status=$2,
			(SELECT count(*) FROM outbox_events WHERE operation_id=o.id AND event_type='operation.transitioned')
			FROM operations o WHERE id=$1`, operation, status).Scan(&matched, &events)
		if err != nil || matched != want || (want && events != 1) || (!want && events != 0) {
			t.Fatalf("want committed=%v, got matched=%v transitions=%d: %v", want, matched, events, err)
		}
	}
	assertCommitted(false)
	if inject {
		for _, commit := range []bool{false, true, true} {
			got, replay, err := complete(unconfirmedRelease(t, ctx, s, commit))
			if !errors.Is(err, errReleaseCommit) || replay || !reflect.ValueOf(got).IsZero() {
				t.Fatalf("commit=%v exposed result=%v replay=%v err=%v", commit, !reflect.ValueOf(got).IsZero(), replay, err)
			}
			assertCommitted(commit)
		}
	}
	got, replay, err := complete(s)
	if err != nil || replay != inject || reflect.ValueOf(got).IsZero() {
		t.Fatalf("confirmed completion result=%v replay=%v err=%v", !reflect.ValueOf(got).IsZero(), replay, err)
	}
	assertCommitted(true)
	return got
}
