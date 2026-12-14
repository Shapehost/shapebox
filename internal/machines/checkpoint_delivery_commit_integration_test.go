//go:build integration

package machines

import (
	"errors"
	"reflect"
	"testing"

	"github.com/shapehost/shapebox/internal/executiongrant"
)

func TestCheckpointDeliveryCommitConfirmation(t *testing.T) {
	s, db, ctx, cert, source, _ := execStoreFixture(t)
	r, _, err := s.Suspend(ctx, "operator", execProject, source.MachineID, "suspend")
	if err != nil {
		t.Fatal(err)
	}
	delivery := func(state string, authorize func(*Store) (executiongrant.Grant, error)) {
		t.Helper()
		next, err := s.NextCheckpoint(ctx, cert)
		if err != nil || next == nil || next.ID != r.ID || next.State != state {
			t.Fatal(state, "missing delivery", err)
		}
		for _, commit := range []bool{false, true} {
			fault := unconfirmedRelease(t, ctx, s, commit)
			if op, err := fault.NextCheckpoint(ctx, cert); !errors.Is(err, errReleaseCommit) || op != nil {
				t.Errorf("%s commit=%v unconfirmed delivery: %v", state, commit, err)
			}
			if g, err := authorize(fault); !errors.Is(err, errReleaseCommit) || !reflect.ValueOf(g).IsZero() {
				t.Errorf("%s commit=%v unconfirmed grant: %v", state, commit, err)
			}
		}
		again, err := s.NextCheckpoint(ctx, cert)
		if err != nil || !reflect.DeepEqual(next, again) {
			t.Fatal(state, "changed command", err)
		}
		if g, err := authorize(s); err != nil || reflect.ValueOf(g).IsZero() {
			t.Fatal(state, "missing grant", err)
		}
	}
	delivery("discovering", func(store *Store) (executiongrant.Grant, error) {
		return store.AuthorizeCheckpointDiscovery(ctx, cert, r.ID, r.Discovery.SHA256())
	})
	discovery := cancelDiscoveryResult(r)
	t.Run("discovery receipt", func(t *testing.T) {
		snapshotCommitSequence(t, ctx, s, func(store *Store) (CheckpointOperation, bool, error) {
			return store.CompleteCheckpointDiscovery(ctx, cert, discovery)
		}, func(committed bool) {
			want := "discovering"
			if committed {
				want = "suspending"
			}
			var state string
			if err := db.QueryRowContext(ctx, "SELECT state FROM machine_checkpoints WHERE id=$1", r.ID).Scan(&state); err != nil || state != want {
				t.Fatal(state, err)
			}
		})
	})
	suspended, receipt := auditDiscover(t, s, ctx, cert, source, r)
	delivery("suspending", func(store *Store) (executiongrant.Grant, error) {
		return store.AuthorizeSuspend(ctx, cert, r.ID, suspended.SuspendCommand.SHA256())
	})
	if _, _, err = s.CompleteSuspend(ctx, cert, receipt); err != nil {
		t.Fatal(err)
	}
	admitted, _, err := s.Resume(ctx, "operator", execProject, source.MachineID, "resume")
	if err != nil {
		t.Fatal(err)
	}
	cmd := *admitted.ResumeCommand
	delivery("resuming", func(store *Store) (executiongrant.Grant, error) {
		return store.AuthorizeResume(ctx, cert, r.ID, cmd.SHA256())
	})
	resumed := auditResumeResult(t, cmd)
	initial := auditCount(t, ctx, db)
	t.Run("resume receipt", func(t *testing.T) {
		got := snapshotCommitSequence(t, ctx, s, func(store *Store) (CheckpointOperation, bool, error) {
			return store.CompleteResume(ctx, cert, resumed)
		}, func(committed bool) {
			want := 0
			if committed {
				want = 1
			}
			var count int
			if err := db.QueryRowContext(ctx, "SELECT count(*) FROM machine_runtime_observations WHERE operation_id=$1", cmd.OperationID).Scan(&count); err != nil || count != want || auditCount(t, ctx, db) != initial+want {
				t.Fatal("resume accounting", count, err)
			}
		})
		if got.ID != r.ID || got.State != "running" || got.ResumeReceipt == nil {
			t.Fatal("missing confirmed resume")
		}
	})
}
