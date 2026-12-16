//go:build integration

package machines

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestSnapshotDeleteRestoreRace(t *testing.T) {
	for _, first := range []string{"machine.restore", "snapshot.delete"} {
		t.Run(first+"_first", func(t *testing.T) {
			s, db, parent, cert, source := snapshotFixture(t, true, true)
			snapshot := snapshotReady(t, s, parent, cert, source, "source-pair")
			ctx, cancel := context.WithTimeout(parent, 10*time.Second)
			defer cancel()

			// Pause the first admission in requireSnapshotBacking after it
			// locks the snapshot. The second must wait on that admission.
			gate, err := db.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer gate.Rollback()
			var pid int
			if err := gate.QueryRowContext(ctx, `SELECT pg_backend_pid() FROM snapshot_reservations
 WHERE snapshot_id=$1 FOR UPDATE`, snapshot.ID).Scan(&pid); err != nil {
				t.Fatal(err)
			}
			admit := func(action, actor string) (bool, error) {
				if action == "machine.restore" {
					_, replay, err := s.RestoreSnapshot(ctx, actor, "project", snapshot.ID, "restore")
					return replay, err
				}
				_, replay, err := s.DeleteSnapshot(ctx, actor, "project", snapshot.ID, "delete")
				return replay, err
			}
			start := func(action string, blocker int) (<-chan error, int) {
				t.Helper()
				done := make(chan error, 1)
				go func() {
					_, err := admit(action, "operator")
					done <- err
				}()
				for {
					var waiter int
					if err := db.QueryRowContext(ctx, `SELECT COALESCE(min(pid),0) FROM pg_stat_activity
 WHERE application_name=current_setting('application_name') AND $1=ANY(pg_blocking_pids(pid))`, blocker).Scan(&waiter); err != nil {
						t.Fatal(err)
					}
					if waiter != 0 {
						return done, waiter
					}
					select {
					case err := <-done:
						t.Fatalf("%s returned before lock wait: %v", action, err)
					case <-time.After(5 * time.Millisecond):
					}
				}
			}
			second, state, refs := "machine.restore", "deleting", 0
			if first == "machine.restore" {
				second, state, refs = "snapshot.delete", "ready", 1
			}
			winner, holder := start(first, pid)
			loser, _ := start(second, holder)
			if err := gate.Rollback(); err != nil {
				t.Fatal(err)
			}
			winErr, loseErr := <-winner, <-loser
			if winErr != nil || !errors.Is(loseErr, ErrConflict) {
				t.Fatalf("%s: %v, %s: %v", first, winErr, second, loseErr)
			}

			if replay, err := admit(first, "operator"); err != nil || !replay {
				t.Fatal("winning request did not replay", replay, err)
			}
			if replay, err := admit(first, "viewer"); !errors.Is(err, ErrUnauthorized) || replay {
				t.Fatal("viewer could replay a mutation", replay, err)
			}

			// Deletion admission alone cannot release the disk charge. Only
			// an admitted restore may create a machine and hold a reference.
			var gotState string
			var disk, liveRefs, reserved, accepted, rejected int
			err = db.QueryRowContext(ctx, `SELECT state,
 (SELECT disk_mib FROM snapshot_reservations WHERE snapshot_id=$1 AND released_at IS NULL),
 (SELECT count(*) FROM snapshot_restore_references WHERE snapshot_id=$1 AND released_at IS NULL),
 (SELECT count(*) FROM machine_reservations WHERE machine_id<>$2 AND released_at IS NULL),
 (SELECT count(*) FROM operations WHERE action=$3),
 (SELECT count(*) FROM operations WHERE action=$4)
 FROM disk_snapshots WHERE id=$1`, snapshot.ID, source.MachineID, first, second).
				Scan(&gotState, &disk, &liveRefs, &reserved, &accepted, &rejected)
			if err != nil {
				t.Fatal(err)
			}
			if gotState != state || disk != 256 || liveRefs != refs || reserved != refs || accepted != 1 || rejected != 0 {
				t.Fatalf("state=%s diskMiB=%d refs=%d reservations=%d winner operations=%d loser operations=%d",
					gotState, disk, liveRefs, reserved, accepted, rejected)
			}
		})
	}
}
