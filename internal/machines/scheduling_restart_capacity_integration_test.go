//go:build integration

package machines

import (
	"context"
	"errors"
	"reflect"
	"sync"
	"testing"
	"time"
)

// The stopped machine keeps all disk capacity on A. A new machine can
// only fit on B, but both admissions need the last project compute slot.
func TestSchedulingRestartBehindUnconfirmedCreate(t *testing.T) {
	for name, commit := range map[string]bool{"rollback": false, "lost_ack": true} {
		t.Run(name, func(t *testing.T) {
			s, db, ctx, cert, first, stopped := deletionFixture(t)
			stop, replay, err := s.Stop(ctx, "operator", "project", first.MachineID, "stop")
			if err != nil || replay {
				t.Fatal("stop", replay, err)
			}
			input := StopResult{StopOperationID: stop.OperationID, CommandSHA256: first.SHA256(), Status: stopped.Status}
			done, replay, err := s.CompleteStop(ctx, cert, input)
			if err != nil || replay || !done.ComputeReleased {
				t.Fatal("stop settlement", done, replay, err)
			}
			f := schedulingEnv{s: s, db: db, ctx: ctx, manifest: string(first.Artifacts)}
			f.capacity(t, "node-a", 1)
			f.node(t, "node-b", "b1", 1)
			limit := Quota{Pool: "lab", Machines: 2, VCPUs: 1, MemoryMiB: slotMiB, DiskMiB: 2 * slotMiB}
			if err := s.ConfigureQuota(ctx, "admin", "project", limit); err != nil {
				t.Fatal(err)
			}
			var template string
			if err := db.QueryRowContext(ctx, `SELECT template_id FROM machines WHERE id=$1`, first.MachineID).Scan(&template); err != nil {
				t.Fatal(err)
			}

			// Observe the create waiting to publish its outbox event and the
			// restart waiting on the create before resolving the transaction.
			ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
			var workers sync.WaitGroup
			defer workers.Wait()
			defer cancel()
			gate, pid, blocked := schedulingOutboxGate(t, db, ctx)
			defer gate.Rollback()
			create := func(store *Store) (Machine, bool, error) {
				return store.Create(ctx, "operator", "project", "peer", template)
			}
			restart := func() (Machine, bool, error) {
				return s.Start(ctx, "operator", "project", first.MachineID, "restart")
			}
			fault := unconfirmedRelease(t, ctx, s, commit)
			created, restarted := make(chan error, 1), make(chan error, 1)
			workers.Go(func() {
				m, again, err := create(fault)
				if again || !reflect.DeepEqual(m, Machine{}) {
					err = errors.New("unconfirmed create exposed a placement")
				}
				created <- err
			})
			writer := blocked(pid, created)
			var next Machine
			workers.Go(func() {
				var again bool
				var err error
				next, again, err = restart()
				if again {
					err = errors.New("unexpected restart replay")
				}
				restarted <- err
			})
			blocked(writer, restarted)
			if err := gate.Rollback(); err != nil {
				t.Fatal(err)
			}
			if err := <-created; !errors.Is(err, errReleaseCommit) {
				t.Fatal("missing commit fault", err)
			}
			restartErr := <-restarted
			peer, replay, err := create(s)
			if commit {
				if !errors.Is(restartErr, ErrQuotaExceeded) || !reflect.DeepEqual(next, Machine{}) {
					t.Fatal("restart took committed peer slot", restartErr)
				}
				if err != nil || !replay || peer.NodeID != "node-b" {
					t.Fatal("missing committed peer", replay, err)
				}
				assertPlacementClaim(t, f, peer, true, true)
			} else {
				if restartErr != nil || next.Generation != 2 || next.NodeID != "node-a" {
					t.Fatal("restart did not take rolled-back slot", restartErr)
				}
				if !errors.Is(err, ErrQuotaExceeded) || replay || !reflect.DeepEqual(peer, Machine{}) {
					t.Fatal("peer retry took restart slot", replay, err)
				}
			}
			// Replaying the old stop must not release a successor's compute.
			if got, again, err := s.CompleteStop(ctx, cert, input); err != nil || !again || got != done {
				t.Fatal("stop replay", got, again, err)
			}
			checkUsage := func(node string, machines, compute int64) {
				t.Helper()
				used, err := usageFor(ctx, db, "node_id", node)
				if err != nil || used.Machines != machines || used.VCPUs != compute ||
					used.MemoryMiB != compute*slotMiB || used.DiskMiB != machines*slotMiB {
					t.Fatal("unexpected charge", node, used, err)
				}
			}
			if commit {
				checkUsage("node-a", 1, 0)
				checkUsage("node-b", 1, 1)
			} else {
				checkUsage("node-a", 1, 1)
				checkUsage("node-b", 0, 0)
			}
			assertCapacityInvariant(t, db, ctx)

			// Raise only compute. The winning key must replay and the refused
			// key must still admit its first placement.
			limit.VCPUs, limit.MemoryMiB = 2, 2*slotMiB
			if err := s.ConfigureQuota(ctx, "admin", "project", limit); err != nil {
				t.Fatal(err)
			}
			head, again, err := restart()
			if err != nil || again == commit || head.ID != first.MachineID || head.Generation != 2 ||
				head.NodeID != "node-a" || (!commit && !reflect.DeepEqual(head, next)) {
				t.Fatal("restart retry", again, err)
			}
			other, again, err := create(s)
			if err != nil || again != commit || other.NodeID != "node-b" || (commit && !reflect.DeepEqual(other, peer)) {
				t.Fatal("peer retry", again, err)
			}
			assertPlacementClaim(t, f, other, true, true)
			cmd, err := s.NextCommand(ctx, cert)
			if err != nil || cmd == nil || cmd.OperationID != head.CurrentOperationID ||
				cmd.PreviousOperationID != first.OperationID || cmd.PreviousCommandSHA256 != first.SHA256() ||
				cmd.DiskOwnerOperationID != first.OperationID || cmd.Generation != 2 {
				t.Fatal("restart lost disk lineage", err)
			}
			checkUsage("node-a", 1, 1)
			checkUsage("node-b", 1, 1)
			assertCapacityInvariant(t, db, ctx)
		})
	}
}
