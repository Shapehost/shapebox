package machines

import (
	"context"
	"database/sql"
	"errors"
)

// The scheduler evaluates the saved command, then reactivates an existing
// reservation. Lock both accounting rows through that update and refuse a
// changed shape, even if the new amount would fit quota and node capacity.
// The checkpoint's initial private copy may already have been disposed.
// Retry copies have separate charges and cannot reduce this reservation.
func lockSuspendedReservations(ctx context.Context, tx *sql.Tx, cp CheckpointOperation, old Command) error {
	return lockCheckpointReservations(ctx, tx, cp, old, false)
}

// Pending damage recovery already holds compute. The disk and checkpoint
// shape checks are identical before and after the reservation transaction.
func lockCheckpointReservations(ctx context.Context, tx *sql.Tx, cp CheckpointOperation, old Command, computeHeld bool) error {
	if cp.NodeID != old.NodeID || cp.MachineID != old.MachineID {
		return ErrConflict
	}
	budget := old.Template.MemoryMiB + old.Template.DiskMiB + 64
	var held int64
	err := tx.QueryRowContext(ctx, `SELECT h.disk_mib
 FROM machine_reservations r JOIN machine_checkpoint_reservations h ON h.node_id=r.node_id AND h.project_id=r.project_id
 WHERE r.machine_id=$1 AND r.node_id=$2 AND r.project_id=$3 AND h.checkpoint_id=$4
 AND r.released_at IS NULL AND (r.compute_released_at IS NULL)=$8 AND r.disk_released_at IS NULL
 AND r.vcpus=$5 AND r.memory_mib=$6 AND r.disk_mib=$7 AND h.released_at IS NULL
 FOR UPDATE OF r,h`, cp.MachineID, cp.NodeID, cp.ProjectID, cp.ID, old.ReservedVCPUs, old.ReservedMemoryMiB, old.ReservedDiskMiB, computeHeld).Scan(&held)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrConflict
	}
	if err != nil {
		return err
	}
	// Legacy retirements record disposal directly. Later disposal paths
	// use the copy-release ledger. Never infer a release from size alone.
	var releases, releasedMiB int64
	err = tx.QueryRowContext(ctx, `SELECT count(*), COALESCE(max(copy_disk_mib),0) FROM (
 SELECT copy_disk_mib FROM checkpoint_resume_disposals
 WHERE checkpoint_id=$1 AND reservation_kind='checkpoint_initial' AND completed_at IS NOT NULL
 UNION ALL
 SELECT d.copy_disk_mib FROM checkpoint_resume_attempts a JOIN checkpoint_resume_copy_releases d
 ON d.resume_operation_id=a.operation_id AND d.checkpoint_id=a.checkpoint_id
 WHERE a.checkpoint_id=$1 AND a.additional_disk_mib=0
 ) AS disposed`, cp.ID).Scan(&releases, &releasedMiB)
	if err != nil {
		return err
	}
	if releases > 1 || releases == 1 && (cp.State == "suspended" || releasedMiB != budget) || held != 3*budget-releasedMiB {
		return ErrConflict
	}
	return nil
}
