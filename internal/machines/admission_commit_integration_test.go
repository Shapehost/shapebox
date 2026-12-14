//go:build integration

package machines

import (
	"context"
	"database/sql"
	"errors"
	"maps"
	"reflect"
	"testing"
)

// Exercise both outcomes behind a lost commit response. The caller must
// retry the same key before treating any placement as confirmed.
func checkAdmissionCommit(t *testing.T, s *Store, db *sql.DB, ctx context.Context, admit func(*Store) (Machine, bool, error), newClaims ...string) Machine {
	t.Helper()
	counts := func() map[string]int {
		t.Helper()
		rows := createRows(t, schedulingEnv{db: db, ctx: ctx})
		rows["audit"] = auditCount(t, ctx, db)
		for k, q := range map[string]string{
			"compute":     "SELECT count(*) FROM machine_reservations WHERE compute_released_at IS NULL AND released_at IS NULL",
			"snapshot":    "SELECT count(*) FROM snapshot_restore_references WHERE released_at IS NULL",
			"publication": "SELECT count(*) FROM publication_restore_references WHERE released_at IS NULL",
		} {
			var n int
			if err := db.QueryRowContext(ctx, q).Scan(&n); err != nil {
				t.Fatal(err)
			}
			rows[k] = n
		}
		return rows
	}
	fault := func(stage string, commit bool) {
		t.Helper()
		m, replayed, err := admit(unconfirmedRelease(t, ctx, s, commit))
		if !errors.Is(err, errReleaseCommit) {
			t.Fatalf("%s missed commit: %v", stage, err)
		}
		if !reflect.DeepEqual(m, Machine{}) || replayed {
			t.Errorf("%s exposed machine=%t replay=%t", stage, m.ID != "", replayed)
		}
	}
	before := counts()
	fault("rollback", false)
	if got := counts(); !maps.Equal(got, before) {
		t.Fatalf("rollback changed claims: %v -> %v", before, got)
	}
	fault("lost acknowledgement", true)
	committed := counts()
	want := maps.Clone(before)
	for _, k := range append(newClaims, "operations", "machine_incarnations", "outbox_events", "audit", "compute") {
		want[k]++
	}
	if !maps.Equal(committed, want) {
		t.Fatalf("unexpected committed claims: got %v, want %v", committed, want)
	}
	fault("failed replay", false)
	m, replayed, err := admit(s)
	if err != nil || !replayed || m.ID == "" || m.CurrentOperationID == "" {
		t.Fatal("missing durable replay", m, replayed, err)
	}
	if got := counts(); !maps.Equal(got, committed) {
		t.Fatalf("replay changed claims: %v -> %v", committed, got)
	}
	var exact bool
	if err := db.QueryRowContext(ctx, `
 SELECT EXISTS(SELECT FROM machine_incarnations i
 JOIN machines m ON m.id=i.machine_id AND m.current_operation_id=i.operation_id
 JOIN machine_reservations r ON r.machine_id=m.id AND r.node_id=m.node_id
 JOIN outbox_events e ON e.operation_id=i.operation_id AND e.event_type='operation.requested'
 WHERE m.id=$1 AND i.operation_id=$2 AND m.node_id=$3 AND i.node_id=$3 AND i.assignment_id=$4
 AND i.generation=$5 AND r.compute_released_at IS NULL AND r.released_at IS NULL
 AND e.payload->>'assignment_id'=i.assignment_id AND i.admission_result IS NOT NULL)`,
		m.ID, m.CurrentOperationID, m.NodeID, m.AssignmentID, m.Generation).Scan(&exact); err != nil || !exact {
		t.Fatal("replayed identity diverged from committed command", err)
	}
	assertCapacityInvariant(t, db, ctx)
	return m
}

func TestAdmissionCommitUncertain(t *testing.T) {
	t.Run("create", func(t *testing.T) {
		f := schedulingFixture(t, "peer")
		f.capacity(t, "node-a", 1)
		f.node(t, "node-b", "b1", 1)
		if err := f.s.ConfigureQuota(f.ctx, "admin", "project", Quota{Pool: "lab", Machines: 1, VCPUs: 4, MemoryMiB: 4096, DiskMiB: 4096}); err != nil {
			t.Fatal(err)
		}
		history := placementHistory(t, f)
		m := checkAdmissionCommit(t, f.s, f.db, f.ctx, func(store *Store) (Machine, bool, error) {
			return store.Create(f.ctx, "operator", "project", "same", f.template.ID)
		}, "machines", "machine_reservations")
		if m.NodeID != "node-a" {
			t.Fatal(m)
		}
		event := assertPlacementClaim(t, f, m, true, true)
		initial := history(m, -1)
		if _, err := f.db.ExecContext(f.ctx, `UPDATE nodes SET last_heartbeat_at=clock_timestamp()-interval '1 day' WHERE id='node-a'`); err != nil {
			t.Fatal(err)
		}
		peer := racePlacementRetries(t, f, m)
		if peer.NodeID != "node-b" || event != assertPlacementClaim(t, f, m, true, true) || !reflect.DeepEqual(initial, history(m, -1)) {
			t.Fatal("placement changed after lost acknowledgement", peer)
		}
		assertPlacementClaim(t, f, peer, true, true)
		assertAdmissionRows(t, f.db, f.ctx, 2)
		assertCapacityInvariant(t, f.db, f.ctx)
	})
	t.Run("restart", func(t *testing.T) {
		s, db, ctx, cert, first, prior := deletionFixture(t)
		stop, _, err := s.Stop(ctx, "operator", "project", first.MachineID, "stop")
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err = s.CompleteStop(ctx, cert, StopResult{StopOperationID: stop.OperationID, CommandSHA256: first.SHA256(), Status: prior.Status}); err != nil {
			t.Fatal(err)
		}
		m := checkAdmissionCommit(t, s, db, ctx, func(store *Store) (Machine, bool, error) {
			return store.Start(ctx, "operator", "project", first.MachineID, "restart")
		})
		if m.Generation != 2 || m.ID != first.MachineID || m.OperationID != first.OperationID || m.CurrentOperationID == first.OperationID {
			t.Fatal(m)
		}
	})
	t.Run("snapshot", func(t *testing.T) {
		s, db, ctx, cert, c := snapshotFixture(t, true, true)
		r := snapshotReady(t, s, ctx, cert, c, "source")
		m := checkAdmissionCommit(t, s, db, ctx, func(store *Store) (Machine, bool, error) {
			return store.RestoreSnapshot(ctx, "operator", "project", r.ID, "restore")
		}, "machines", "machine_reservations", "snapshot")
		if m.ID == c.MachineID {
			t.Fatal(m)
		}
	})
	t.Run("publication", func(t *testing.T) {
		s, db, ctx, _, _, p, backend := publicationRestoreFixture(t)
		checkAdmissionCommit(t, s, db, ctx, func(store *Store) (Machine, bool, error) {
			return store.RestorePublication(ctx, "operator", "project", p.ID, "restore", backend)
		}, "machines", "machine_reservations", "publication")
	})
}
