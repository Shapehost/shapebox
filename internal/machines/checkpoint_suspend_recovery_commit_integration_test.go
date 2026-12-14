//go:build integration

package machines

import (
	"errors"
	"reflect"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

func TestCheckpointSuspendRecoveryCommitConfirmation(t *testing.T) {
	for _, class := range []hostruntime.SuspendResidueClass{hostruntime.SuspendResiduePausedUnpublished, hostruntime.SuspendResidueOwnerLost} {
		t.Run(string(class), func(t *testing.T) {
			s, db, ctx, cert, r := failedSuspendCheckpoint(t)
			before := suspendLifecycle(t, db, ctx, r.ID)
			hash := r.SuspendCommand.SHA256()
			var stored string
			for _, commit := range []bool{false, true, true} {
				q, g, err := unconfirmedRelease(t, ctx, s, commit).CheckpointSuspendRecoveryProbe(ctx, cert, r.ID, hash)
				if !errors.Is(err, errReleaseCommit) || !reflect.ValueOf(q).IsZero() || !reflect.ValueOf(g).IsZero() {
					t.Errorf("commit=%v probe visible=%v grant visible=%v err=%v", commit, !reflect.ValueOf(q).IsZero(), !reflect.ValueOf(g).IsZero(), err)
				}
				var current string
				err = db.QueryRowContext(ctx, `SELECT COALESCE(suspend_probe::text,'') FROM machine_checkpoints WHERE id=$1`, r.ID).Scan(&current)
				if err != nil || (current != "") != commit || (stored != "" && current != stored) || suspendLifecycle(t, db, ctx, r.ID) != before {
					t.Fatal("probe persistence", commit, err)
				}
				stored = current
			}
			q, g, err := s.CheckpointSuspendRecoveryProbe(ctx, cert, r.ID, hash)
			var matches bool
			if err != nil || !q.Valid() || reflect.ValueOf(g).IsZero() {
				t.Fatal("confirmed probe", err)
			}
			if err = db.QueryRowContext(ctx, `SELECT suspend_probe=$2::jsonb FROM machine_checkpoints WHERE id=$1`, r.ID, stored).Scan(&matches); err != nil || !matches {
				t.Fatal("probe changed", err)
			}
			input := suspendObservationFor(q, class)
			got := snapshotCommitSequence(t, ctx, s, func(store *Store) (hostruntime.SuspendRecoveryObservation, bool, error) {
				return store.ObserveCheckpointSuspendRecovery(ctx, cert, input)
			}, func(committed bool) {
				record, found, err := s.CheckpointSuspendRecoveryRecord(ctx, r.ID)
				if err != nil || found != committed || (found && !sameCheckpointJSON(record, input)) {
					t.Fatal("record", committed, err)
				}
				held := committed && class == hostruntime.SuspendResidueOwnerLost
				var events int
				if err = db.QueryRowContext(ctx, `SELECT count(*) FROM outbox_events WHERE event_type='machine.runtime_observed' AND payload->>'checkpoint_id'=$1`, r.ID).Scan(&events); err != nil {
					t.Fatal(err)
				}
				if held {
					state, observed := suspendRecoveryColumns(t, db, ctx, r.ID)
					if events != 1 || state != "suspend_recovery_required" || observed != "recovery_required" {
						t.Fatal("held observation", events, state, observed)
					}
				} else if events != 0 || suspendLifecycle(t, db, ctx, r.ID) != before {
					t.Fatal("unexpected lifecycle change", events)
				}
			})
			if !sameCheckpointJSON(got, input) {
				t.Fatal("replayed observation changed")
			}
		})
	}
}
