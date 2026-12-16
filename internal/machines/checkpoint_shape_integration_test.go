//go:build integration

package machines

import (
	"context"
	"database/sql"
	"errors"
	"reflect"
	"testing"
)

// Simulate an inconsistent accounting row while the runtime is absent.
// No API resize is needed to exercise the stored-state admission guard.
func checkSuspendedShape(t *testing.T, ctx context.Context, db *sql.DB, machine string, admit func(*testing.T) error) {
	t.Helper()
	for _, column := range []string{"vcpus", "memory_mib", "disk_mib", "checkpoint_disk", "unproven_copy_release"} {
		t.Run("drift_"+column, func(t *testing.T) {
			set := func(delta int) {
				t.Helper()
				query := "UPDATE machine_reservations SET " + column + "=" + column + "+$2 WHERE machine_id=$1 AND released_at IS NULL AND disk_released_at IS NULL AND compute_released_at IS NOT NULL"
				if column == "checkpoint_disk" || column == "unproven_copy_release" {
					query = `UPDATE machine_checkpoint_reservations SET disk_mib=disk_mib+$2 WHERE checkpoint_id IN (SELECT id FROM machine_checkpoints WHERE machine_id=$1) AND released_at IS NULL`
				}
				result, err := db.ExecContext(ctx, query, machine, delta)
				if err != nil {
					t.Fatal(err)
				}
				if count, err := result.RowsAffected(); err != nil || count != 1 {
					t.Fatal("missing suspended reservation", count, err)
				}
			}
			delta := -1
			if column == "vcpus" {
				delta = 1
			}
			if column == "unproven_copy_release" {
				// A plausible two-copy budget without a disposal receipt
				// must fail just like a single missing MiB.
				if err := db.QueryRowContext(ctx, `SELECT -(h.disk_mib/3) FROM machine_checkpoint_reservations h JOIN machine_checkpoints c ON c.id=h.checkpoint_id WHERE c.machine_id=$1 AND h.released_at IS NULL`, machine).Scan(&delta); err != nil {
					t.Fatal(err)
				}
			}
			set(delta)
			snapshot := func() string {
				t.Helper()
				var state string
				if err := db.QueryRowContext(ctx, `SELECT jsonb_build_array(m,r,c,h,(SELECT count(*) FROM operations))::text
 FROM machines m JOIN machine_reservations r ON r.machine_id=m.id
 JOIN machine_checkpoints c ON c.machine_id=m.id
 JOIN machine_checkpoint_reservations h ON h.checkpoint_id=c.id
 WHERE m.id=$1 AND h.released_at IS NULL`, machine).Scan(&state); err != nil {
					t.Fatal(err)
				}
				return state
			}
			before := snapshot()
			if err := admit(t); !errors.Is(err, ErrConflict) || snapshot() != before {
				t.Fatal("drift admitted or checkpoint state changed", err)
			}
			set(-delta)
		})
	}
}

func TestSuspendedResumeRequiresOriginalShape(t *testing.T) {
	s, db, ctx, cert, c, _ := execStoreFixture(t)
	collectionResumeAttempt(t, s, ctx, cert, c, "shape", nil, true)
	resume := func() (CheckpointOperation, bool, error) {
		return s.Resume(ctx, "operator", execProject, c.MachineID, "resume-shape")
	}
	checkSuspendedShape(t, ctx, db, c.MachineID, func(t *testing.T) error {
		op, replayed, err := resume()
		if replayed || !reflect.ValueOf(op).IsZero() {
			t.Fatal("drift returned resume evidence")
		}
		return err
	})
	op, replayed, err := resume()
	if err != nil || replayed || op.ResumeCommand == nil || op.ResumeCommand.ReservedVCPUs != c.ReservedVCPUs || op.ResumeCommand.ReservedMemoryMiB != c.ReservedMemoryMiB || op.ResumeCommand.ReservedDiskMiB != c.ReservedDiskMiB {
		t.Fatal("original shape did not resume", err)
	}
}

func TestSuspendRequiresRunningReservation(t *testing.T) {
	s, db, ctx, _, c, _ := execStoreFixture(t)
	suspend := func() (CheckpointOperation, bool, error) {
		return s.Suspend(ctx, "operator", execProject, c.MachineID, "suspend-shape")
	}
	// A one-MiB undercharge would turn a refusal into an exact fit.
	need := c.ReservedDiskMiB + 3*(c.Template.MemoryMiB+c.Template.DiskMiB+64)
	cap := Capacity{VCPUs: 10, MemoryMiB: 10000, DiskMiB: need - 1}
	if err := s.ConfigureCapacity(ctx, "admin", c.NodeID, cap); err != nil {
		t.Fatal(err)
	}
	set := func(cpu, mem, disk int64) {
		t.Helper()
		if _, err := db.ExecContext(ctx, `UPDATE machine_reservations SET vcpus=$2,memory_mib=$3,disk_mib=$4 WHERE machine_id=$1`, c.MachineID, cpu, mem, disk); err != nil {
			t.Fatal(err)
		}
	}
	for _, drift := range []struct{ cpu, mem, disk int64 }{{0, 0, -1}, {0, -1, 0}, {1, 0, 0}} {
		set(c.ReservedVCPUs+drift.cpu, c.ReservedMemoryMiB+drift.mem, c.ReservedDiskMiB+drift.disk)
		if op, replay, err := suspend(); !errors.Is(err, ErrConflict) || replay || !reflect.ValueOf(op).IsZero() {
			t.Fatalf("reservation drift %+v: %v, replay=%v", drift, err, replay)
		}
	}
	set(c.ReservedVCPUs, c.ReservedMemoryMiB, c.ReservedDiskMiB)
	if _, _, err := suspend(); !errors.Is(err, ErrNoCapacity) {
		t.Fatal("one MiB short", err)
	}
	cap.DiskMiB = need
	if err := s.ConfigureCapacity(ctx, "admin", c.NodeID, cap); err != nil {
		t.Fatal(err)
	}
	op, replay, err := suspend()
	if err != nil || replay || op.ID == "" {
		t.Fatal("exact fit with original key", err, replay)
	}
	assertCapacityInvariant(t, db, ctx)
}

func TestResumeRequiresCapacityForRetainedDisk(t *testing.T) {
	s, db, ctx, cert, c, _ := execStoreFixture(t)
	collectionResumeAttempt(t, s, ctx, cert, c, "retained", nil, true)
	resume := func() (CheckpointOperation, bool, error) {
		return s.Resume(ctx, "operator", execProject, c.MachineID, "resume-retained")
	}
	// Simulate restoring ceilings from an older database while both
	// reservation rows still match the running command and checkpoint.
	held := c.ReservedDiskMiB + 3*(c.Template.MemoryMiB+c.Template.DiskMiB+64)
	for _, tc := range []struct {
		query, id string
		want      error
	}{
		{`UPDATE project_quotas SET disk_mib=$2 WHERE project_id=$1`, execProject, ErrQuotaExceeded},
		{`UPDATE node_capacities SET disk_mib=$2 WHERE node_id=$1`, c.NodeID, ErrNoCapacity},
	} {
		if _, err := db.ExecContext(ctx, tc.query, tc.id, held-1); err != nil {
			t.Fatal(err)
		}
		if op, replay, err := resume(); !errors.Is(err, tc.want) || replay || !reflect.ValueOf(op).IsZero() {
			t.Fatalf("%s one MiB short: got %v, replay=%v, want %v", tc.id, err, replay, tc.want)
		}
		if _, err := db.ExecContext(ctx, tc.query, tc.id, held); err != nil {
			t.Fatal(err)
		}
	}
	op, replay, err := resume()
	if err != nil || replay || op.ResumeCommand == nil {
		t.Fatal("exact fit with original key", err, replay)
	}
	assertCapacityInvariant(t, db, ctx)
}
