//go:build integration

package machines

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/shapehost/shapebox/internal/executiongrant"
)

// Interrupt admission, the original committed write and its exact replay.
// Keep the ordinary path in the same fixture for comparison.
func lifecycleAdmission[T any](t *testing.T, ctx context.Context, s *Store, inject bool, do func(*Store) (T, bool, error)) T {
	t.Helper()
	if !inject {
		got, replay, err := do(s)
		if err != nil || replay {
			t.Fatal("admission", replay, err)
		}
		return got
	}
	initial := auditCount(t, ctx, s.db)
	return snapshotCommitSequence(t, ctx, s, do, func(committed bool) {
		want := initial
		if committed {
			want++
		}
		if auditCount(t, ctx, s.db) != want {
			t.Fatal("admission audit count")
		}
	})
}

func lifecyclePreparation[T any](t *testing.T, ctx context.Context, s *Store, inject bool, op string, do func(*Store) (T, executiongrant.Grant, error)) (T, executiongrant.Grant, error) {
	t.Helper()
	if inject {
		for _, commit := range []bool{false, true, true} {
			q, g, err := do(unconfirmedRelease(t, ctx, s, commit))
			if !errors.Is(err, errReleaseCommit) || !reflect.ValueOf(q).IsZero() || !reflect.ValueOf(g).IsZero() {
				t.Errorf("commit=%v unconfirmed preparation: %v", commit, err)
			}
			var stored bool
			if err = s.db.QueryRowContext(ctx, `SELECT preparation_request IS NOT NULL FROM checkpoint_transition_lifecycle WHERE operation_id=$1`, op).Scan(&stored); err != nil || stored != commit {
				t.Fatal("preparation", stored, err)
			}
		}
	}
	return do(s)
}

func lifecycleGrant(t *testing.T, ctx context.Context, s *Store, inject bool, op string, do func(*Store) (executiongrant.Grant, error)) (executiongrant.Grant, error) {
	t.Helper()
	if inject {
		for _, commit := range []bool{false, true, true} {
			g, err := do(unconfirmedRelease(t, ctx, s, commit))
			if !errors.Is(err, errReleaseCommit) || !reflect.ValueOf(g).IsZero() {
				t.Errorf("commit=%v unconfirmed execution grant: %v", commit, err)
			}
			var n int
			if err = s.db.QueryRowContext(ctx, `SELECT count(*) FROM checkpoint_transition_execution_grants WHERE operation_id=$1`, op).Scan(&n); err != nil || n > 1 || (n == 1) != commit {
				t.Fatal("execution ledger", n, err)
			}
		}
	}
	return do(s)
}
