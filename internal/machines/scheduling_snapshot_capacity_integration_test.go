//go:build integration

package machines

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// Deletion and restore use different snapshots but serialize on the same
// node. Both project and node usage must be measured after that wait.
func TestSchedulingRestoreBehindSnapshotRelease(t *testing.T) {
	const exact = 768 + 256 + 768 // stopped source, retained pair and fork
	for _, tc := range []struct {
		name          string
		node, project int64
		commit        bool
		refused       error
	}{
		{"node commit", exact, 4096, true, nil},
		{"node rollback", exact, 4096, false, ErrNoCapacity},
		{"project commit", 4096, exact, true, nil},
		{"project rollback", 4096, exact, false, ErrQuotaExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, db, parent, cert, source := snapshotFixture(t, true, true)
			keep := snapshotReady(t, s, parent, cert, source, "keep")
			retire := snapshotReady(t, s, parent, cert, source, "retire")
			if err := s.ConfigureQuota(parent, "admin", "project", Quota{Pool: "lab", Machines: 4, VCPUs: 4, MemoryMiB: 4096, DiskMiB: tc.project}); err != nil {
				t.Fatal(err)
			}
			if err := s.ConfigureCapacity(parent, "admin", source.NodeID, Capacity{VCPUs: 4, MemoryMiB: 4096, DiskMiB: tc.node}); err != nil {
				t.Fatal(err)
			}
			removal, _, err := s.DeleteSnapshot(parent, "operator", "project", retire.ID, "delete")
			if err != nil {
				t.Fatal(err)
			}
			receipt := hostruntime.SnapshotResult{Version: 1, OperationID: removal.OperationID, CommandSHA256: removal.CommandSHA256, SnapshotID: retire.ID, State: "deleted", Manifest: retire.Manifest, ManifestSHA256: retire.ManifestSHA256}
			ctx, cancel := context.WithTimeout(parent, 15*time.Second)
			defer cancel()
			fault := unconfirmedRelease(t, ctx, s, tc.commit)
			gate, pid, blocked := schedulingOutboxGate(t, db, ctx)
			deleted, placed := make(chan error, 1), make(chan error, 1)
			go func() {
				result, replay, e := fault.CompleteSnapshot(ctx, cert, receipt)
				if replay || result != (SnapshotCompletion{}) {
					e = errors.New("exposed unconfirmed deletion")
				}
				deleted <- e
			}()
			writer := blocked(pid, deleted)
			restore := func() (Machine, bool, error) {
				return s.RestoreSnapshot(ctx, "operator", "project", keep.ID, "restore")
			}
			var fork Machine
			go func() {
				m, replay, e := restore()
				fork = m
				if replay {
					e = errors.New("unexpected replay")
				}
				placed <- e
			}()
			first := blocked(writer, placed)
			// A distinct request key competes for the same project quota.
			// Observe the actual quota wait before releasing the deletion.
			competing := make(chan error, 1)
			go func() {
				m, replay, e := s.RestoreSnapshot(ctx, "operator", "project", keep.ID, "competing")
				if replay || m.ID != "" {
					e = errors.New("competing restore was placed")
				}
				competing <- e
			}()
			second := blocked(first, competing)
			var waitingOnQuota bool
			if err := db.QueryRowContext(ctx, `SELECT query LIKE '%FROM project_quotas%FOR UPDATE%'
 FROM pg_stat_activity WHERE pid=$1 AND $2=ANY(pg_blocking_pids(pid))`, second, first).Scan(&waitingOnQuota); err != nil || !waitingOnQuota {
				t.Fatal("second restore did not wait for quota", err)
			}
			if err = gate.Rollback(); err != nil {
				t.Fatal(err)
			}
			if err = <-deleted; !errors.Is(err, errReleaseCommit) {
				t.Fatal("missing commit fault", err)
			}
			if err = <-placed; !errors.Is(err, tc.refused) || (fork.ID != "") != tc.commit {
				t.Fatal("queued placement", fork.ID, err)
			}
			want := ErrNoCapacity
			if tc.project == exact {
				want = ErrQuotaExceeded
			}
			if err := <-competing; !errors.Is(err, want) {
				t.Fatal("second restore", err)
			}
			// Check durable state before retrying either request. A retry must
			// not hide a missing reference or a leaked allocation.
			wantForks := 0
			if tc.commit {
				wantForks = 1
			}
			var intact bool
			if err := db.QueryRowContext(ctx, `SELECT
 (SELECT released_at IS NULL FROM snapshot_reservations WHERE snapshot_id=$1)
 AND (SELECT (released_at IS NOT NULL)=$3 FROM snapshot_reservations WHERE snapshot_id=$2)
 AND (SELECT count(*) FROM operations WHERE action='machine.restore')=$4
 AND (SELECT count(*) FROM snapshot_restore_references)=$4
 AND (SELECT count(*) FROM machines)=$5`,
				keep.ID, retire.ID, tc.commit, wantForks, 1+wantForks).Scan(&intact); err != nil || !intact {
				t.Fatal("unexpected state before retry", err)
			}
			if !tc.commit {
				for column, key := range map[string]string{"node_id": source.NodeID, "project_id": "project"} {
					u, err := usageFor(ctx, db, column, key)
					if err != nil || u.DiskMiB != 768+2*256 || u.Machines != 1 {
						t.Fatal("rollback lost reservations", column, u, err)
					}
				}
			}
			if done, replay, err := s.CompleteSnapshot(ctx, cert, receipt); err != nil || replay != tc.commit || done.DiskReservationHeld {
				t.Fatal("deletion retry", replay, err)
			}
			next, replay, err := restore()
			if err != nil || replay != tc.commit || next.NodeID != source.NodeID || (replay && next.ID != fork.ID) {
				t.Fatal("restore retry", replay, err)
			}
			for column, key := range map[string]string{"node_id": source.NodeID, "project_id": "project"} {
				u, err := usageFor(ctx, db, column, key)
				if err != nil || u.DiskMiB != exact || u.Machines != 2 {
					t.Fatal(column, u, err)
				}
			}
			var linked int
			if err := db.QueryRowContext(ctx, `SELECT count(*) FROM snapshot_restore_references r
 JOIN operations o ON o.id=r.operation_id
 JOIN outbox_events e ON e.operation_id=o.id AND e.event_type='operation.requested'
 JOIN machine_reservations m ON m.machine_id=r.machine_id
 WHERE r.machine_id=$1 AND r.snapshot_id=$2 AND r.released_at IS NULL
 AND o.action='machine.restore' AND o.idempotency_key='restore'
 AND m.disk_mib=768 AND m.disk_released_at IS NULL AND m.compute_released_at IS NULL`,
				next.ID, keep.ID).Scan(&linked); err != nil || linked != 1 {
				t.Fatal("restore reference, event and fork reservation", linked, err)
			}
			assertCapacityInvariant(t, db, ctx)
		})
	}
}
