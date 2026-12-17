//go:build integration

package machines

import (
	"context"
	"database/sql"
	"errors"
	"reflect"
	"testing"
	"time"
)

// A suspended machine keeps its disks. Its same-host resume must compete
// for compute with another project's create, including after a lost commit
// acknowledgement. A spare node can take the create but never the resume.
func TestSchedulingResumeBehindUnconfirmedCreate(t *testing.T) {
	const checkpointMiB = 3 * (256 + 256 + 64)
	const fullDisk = 2*slotMiB + checkpointMiB
	for _, tc := range []struct {
		name              string
		memory, disk      int64
		committed, denied bool
		createNode        string
	}{
		{"exact fit", 2 * slotMiB, fullDisk, true, false, "node-a"},
		{"memory short", 2*slotMiB - 1, fullDisk, true, true, "node-a"},
		{"memory short rollback", 2*slotMiB - 1, fullDisk, false, false, "node-b"},
		{"disk short", 2 * slotMiB, fullDisk - 1, true, false, "node-b"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, db, ctx, cert, start, template := execStoreFixture(t)
			collectionResumeAttempt(t, s, ctx, cert, start, "suspend", nil, true)
			capA := Capacity{VCPUs: 4, MemoryMiB: tc.memory, DiskMiB: tc.disk}
			if err := s.ConfigureCapacity(ctx, "admin", "node-a", capA); err != nil {
				t.Fatal(err)
			}
			f := schedulingEnv{s: s, db: db, ctx: ctx, manifest: string(start.Artifacts)}
			f.node(t, "node-b", "b1", 1)

			// Block the outbox insert after the placement writes. Observe both
			// waits in this fixture's backends before allowing the create to finish.
			ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
			defer cancel()
			gate, pid, blocked := schedulingOutboxGate(t, db, ctx)
			create := func(store *Store) (Machine, bool, error) {
				return store.Create(ctx, "operator", "project", "peer", template.ID)
			}
			fault := unconfirmedRelease(t, ctx, s, tc.committed)
			created, resumed := make(chan error, 1), make(chan error, 1)
			go func() {
				m, replayed, err := create(fault)
				if replayed || !reflect.DeepEqual(m, Machine{}) {
					err = errors.New("exposed unconfirmed placement")
				}
				created <- err
			}()
			writer := blocked(pid, created)
			resume := func() (CheckpointOperation, bool, error) {
				return s.Resume(ctx, "operator", execProject, start.MachineID, "resume")
			}
			var r CheckpointOperation
			go func() {
				var replay bool
				var e error
				r, replay, e = resume()
				if replay {
					e = errors.New("unexpected replay")
				}
				resumed <- e
			}()
			blocked(writer, resumed)
			if err := gate.Rollback(); err != nil {
				t.Fatal(err)
			}
			if err := <-created; !errors.Is(err, errReleaseCommit) {
				t.Fatal("missing commit fault", err)
			}
			err := <-resumed
			if tc.denied {
				if !errors.Is(err, ErrNoCapacity) || r.ResumeCommand != nil {
					t.Fatal("expected capacity refusal", err)
				}
				var intact bool
				if err = db.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM machine_checkpoints c
 JOIN machine_reservations m ON m.machine_id=c.machine_id
 JOIN machine_checkpoint_reservations h ON h.checkpoint_id=c.id
 WHERE c.machine_id=$1 AND c.state='suspended' AND c.resume_operation_id IS NULL
 AND m.compute_released_at IS NOT NULL AND m.disk_released_at IS NULL
 AND h.released_at IS NULL AND h.disk_mib=$2)
 AND NOT EXISTS(SELECT FROM checkpoint_resume_attempts)`, start.MachineID, checkpointMiB).Scan(&intact); err != nil || !intact {
					t.Fatal("refusal changed suspension", err)
				}
				capA.MemoryMiB++
				if err = s.ConfigureCapacity(ctx, "admin", "node-a", capA); err != nil {
					t.Fatal(err)
				}
				var replay bool
				r, replay, err = resume()
				if replay {
					t.Fatal("refused resume consumed key")
				}
			}
			if err != nil || r.ResumeCommand == nil || r.ResumeCommand.NodeID != "node-a" || r.ResumeCommand.Generation != 2 {
				t.Fatal("bound resume", err)
			}
			peer, replay, err := create(s)
			if err != nil || replay != tc.committed || peer.NodeID != tc.createNode {
				t.Fatal("peer retry", peer.NodeID, replay, err)
			}
			assertPlacementClaim(t, f, peer, true, true)
			same, replay, err := resume()
			if err != nil || !replay || same.ResumeCommand == nil || same.ResumeCommand.SHA256() != r.ResumeCommand.SHA256() {
				t.Fatal("resume replay", err)
			}
			for node, slots := range map[string]int64{"node-a": 1, "node-b": 0} {
				if node == peer.NodeID {
					slots++
				}
				disk := slots * slotMiB
				if node == "node-a" {
					disk += checkpointMiB
				}
				u, err := usageFor(ctx, db, "node_id", node)
				if err != nil || u.Machines != slots || u.VCPUs != slots || u.MemoryMiB != slots*slotMiB || u.DiskMiB != disk {
					t.Fatalf("%s usage %+v: %v", node, u, err)
				}
			}
			assertCapacityInvariant(t, db, ctx)
		})
	}
}

// Stop a writer after its reservation change but before commit. Restrict
// lock observations to backends belonging to this fixture's schema.
func schedulingOutboxGate(t *testing.T, db *sql.DB, ctx context.Context) (*sql.Tx, int, func(int, <-chan error) int) {
	t.Helper()
	gate, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = gate.Rollback() })
	if _, err = gate.ExecContext(ctx, "LOCK TABLE outbox_events IN SHARE MODE"); err != nil {
		t.Fatal(err)
	}
	var pid int
	if err = gate.QueryRowContext(ctx, "SELECT pg_backend_pid()").Scan(&pid); err != nil {
		t.Fatal(err)
	}
	blocked := func(blocker int, done <-chan error) int {
		t.Helper()
		for {
			var waiter int
			if err := db.QueryRowContext(ctx, `SELECT COALESCE(min(pid),0) FROM pg_stat_activity
 WHERE application_name=current_setting('application_name') AND $1=ANY(pg_blocking_pids(pid))`, blocker).Scan(&waiter); err != nil {
				t.Fatal(err)
			}
			if waiter != 0 {
				return waiter
			}
			select {
			case err := <-done:
				t.Fatal("transaction returned before lock wait", err)
			case <-time.After(5 * time.Millisecond):
			}
		}
	}
	return gate, pid, blocked
}
