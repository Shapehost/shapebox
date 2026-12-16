//go:build integration

package machines

import (
	"errors"
	"testing"
)

// Neither the clean stop nor creating the pair frees the source's disk.
// A local fork also needs a fresh writable pair and its own snapshot headroom.
func TestSnapshotLocalPairDiskBoundaries(t *testing.T) {
	s, db, ctx, cert, source := snapshotFixture(t, true, true)
	const sourceDisk, pairDisk, forkDisk = 768, 256, 768
	const captureTotal = sourceDisk + pairDisk
	const restoreTotal = captureTotal + forkDisk
	checkUsage := func(machines, disk int64) {
		t.Helper()
		for column, key := range map[string]string{"node_id": source.NodeID, "project_id": "project"} {
			got, err := usageFor(ctx, db, column, key)
			if err != nil || got.Machines != machines || got.DiskMiB != disk {
				t.Fatalf("%s usage %+v, want %d machines and %d MiB: %v", column, got, machines, disk, err)
			}
		}
		assertCapacityInvariant(t, db, ctx)
	}
	limits := func(project, node int64) {
		t.Helper()
		if err := s.ConfigureQuota(ctx, "admin", "project", Quota{Pool: "lab", Machines: 4, VCPUs: 4, MemoryMiB: 4096, DiskMiB: project}); err != nil {
			t.Fatal(err)
		}
		if err := s.ConfigureCapacity(ctx, "admin", source.NodeID, Capacity{VCPUs: 4, MemoryMiB: 4096, DiskMiB: node}); err != nil {
			t.Fatal(err)
		}
	}
	shortages := []struct {
		project, node int64
		want          error
	}{{1, 0, ErrQuotaExceeded}, {0, 1, ErrNoCapacity}}
	for _, short := range shortages {
		limits(captureTotal-short.project, captureTotal-short.node)
		if snap, replay, err := s.CreateSnapshot(ctx, "operator", "project", source.MachineID, "pair"); !errors.Is(err, short.want) || replay || snap.ID != "" {
			t.Fatal("capture with one MiB missing", snap.ID, replay, err)
		}
		checkUsage(1, sourceDisk)
	}
	limits(captureTotal, captureTotal)
	pair := snapshotReady(t, s, ctx, cert, source, "pair")
	checkUsage(1, captureTotal)
	for _, short := range shortages {
		limits(restoreTotal-short.project, restoreTotal-short.node)
		if m, replay, err := s.RestoreSnapshot(ctx, "operator", "project", pair.ID, "fork"); !errors.Is(err, short.want) || replay || m.ID != "" {
			t.Fatal("restore with one MiB missing", m.ID, replay, err)
		}
		checkUsage(1, captureTotal)
	}
	limits(restoreTotal, restoreTotal)
	fork, replay, err := s.RestoreSnapshot(ctx, "operator", "project", pair.ID, "fork")
	if err != nil || replay || fork.ID == "" || fork.NodeID != source.NodeID {
		t.Fatal("exact restore", fork.ID, replay, err)
	}
	if again, replayed, err := s.RestoreSnapshot(ctx, "operator", "project", pair.ID, "fork"); err != nil || !replayed || again.ID != fork.ID {
		t.Fatal("restore replay", again.ID, replayed, err)
	}
	checkUsage(2, restoreTotal)
	// Verify the individual holds independently of the scheduler's usage sum.
	var stopped, snapshot, restored int64
	err = db.QueryRowContext(ctx, `SELECT
 (SELECT disk_mib FROM machine_reservations WHERE machine_id=$1 AND compute_released_at IS NOT NULL AND disk_released_at IS NULL),
 (SELECT disk_mib FROM snapshot_reservations WHERE snapshot_id=$2 AND released_at IS NULL),
 (SELECT disk_mib FROM machine_reservations WHERE machine_id=$3 AND compute_released_at IS NULL AND disk_released_at IS NULL)`,
		source.MachineID, pair.ID, fork.ID).Scan(&stopped, &snapshot, &restored)
	if err != nil || stopped != sourceDisk || snapshot != pairDisk || restored != forkDisk {
		t.Fatal("source, snapshot and fork holds", stopped, snapshot, restored, err)
	}
	command, err := s.NextCommand(ctx, cert)
	if err != nil || command == nil || command.MachineID != fork.ID || command.ReservedDiskMiB != forkDisk {
		t.Fatal("fork disk reservation", err)
	}
}
