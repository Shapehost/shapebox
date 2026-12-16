//go:build integration

package machines

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// The two operations use different snapshots. Their only contention is
// the same source node, where the fork needs the retiring pair's space.
func TestSchedulingRestoreBehindSnapshotRelease(t *testing.T) {
	for _, tc := range []struct {
		name    string
		commit  bool
		refused error
	}{
		{"commit", true, nil},
		{"rollback", false, ErrNoCapacity},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, db, parent, cert, source := snapshotFixture(t, true, true)
			keep := snapshotReady(t, s, parent, cert, source, "keep")
			retire := snapshotReady(t, s, parent, cert, source, "retire")
			// Source + one retained pair + one fork, with no spare disk.
			const exact = 768 + 256 + 768
			if err := s.ConfigureCapacity(parent, "admin", source.NodeID, Capacity{VCPUs: 4, MemoryMiB: 4096, DiskMiB: exact}); err != nil {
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
			blocked(writer, placed)
			if err = gate.Rollback(); err != nil {
				t.Fatal(err)
			}
			if err = <-deleted; !errors.Is(err, errReleaseCommit) {
				t.Fatal("missing commit fault", err)
			}
			if err = <-placed; !errors.Is(err, tc.refused) || (fork.ID != "") != tc.commit {
				t.Fatal("queued placement", fork.ID, err)
			}
			if !tc.commit {
				u, err := usageFor(ctx, db, "node_id", source.NodeID)
				if err != nil || u.DiskMiB != 768+2*256 || u.Machines != 1 {
					t.Fatal("rollback lost reservations", u, err)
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
			assertCapacityInvariant(t, db, ctx)
		})
	}
}
