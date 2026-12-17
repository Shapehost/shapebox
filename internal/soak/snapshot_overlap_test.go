package soak

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"
)

// Hold both workers after admission and before either observes readiness.
// Drain polls for deleted snapshots must still pass through.
type snapshotBarrier struct {
	*fakeCluster
	waiting chan string
	release chan struct{}
}

func (b *snapshotBarrier) CreateSnapshot(ctx context.Context, machine string) (string, string, error) {
	id, _, err := b.fakeCluster.CreateSnapshot(ctx, machine)
	return id, fmt.Sprintf("%032x", id), err
}

func (b *snapshotBarrier) SnapshotState(ctx context.Context, id string) (string, error) {
	state, err := b.fakeCluster.SnapshotState(ctx, id)
	if state == "ready" {
		select {
		case b.waiting <- id:
		case <-ctx.Done():
			return "", ctx.Err()
		}
		select {
		case <-b.release:
			if ctx.Err() != nil {
				return "", ctx.Err()
			}
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
	return state, err
}

func TestSnapshotRestoreOverlapWithPressure(t *testing.T) {
	for _, interrupt := range []bool{false, true} {
		name := "both complete"
		if interrupt {
			name = "cancel one after admission"
		}
		t.Run(name, func(t *testing.T) {
			f := newFakeCluster()
			r, cfg := canaryRunner(t, f, false)
			b := &snapshotBarrier{f, make(chan string, 2), make(chan struct{})}
			r.API = b
			r.Cfg.MaxMachines = 5 // three sources and two reserved forks
			r.phase.Store(PhaseSteady)
			r.steadyClock = time.Now()
			for range 3 {
				mustRun(t, r, "create")
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			var wg sync.WaitGroup
			defer wg.Wait()
			defer cancel()
			first, abort := context.WithCancel(ctx)
			defer abort()
			for i, workerCtx := range []context.Context{first, ctx} {
				wg.Go(func() {
					if !r.runAction(workerCtx, i+1, "snapshot_restore") {
						t.Errorf("worker %d failed to reserve a fork", i+1)
					}
				})
			}
			var ids [2]string
			for i := range ids {
				select {
				case ids[i] = <-b.waiting:
				case <-ctx.Done():
					t.Fatal("no concurrent snapshot waits")
				}
			}
			r.fleet.mu.Lock()
			ownerA, ownerB := r.fleet.snapshots[ids[0]], r.fleet.snapshots[ids[1]]
			paired := ownerA != "" && ownerB != "" && ownerA != ownerB && r.fleet.pending == 2 &&
				r.fleet.snapCanary[ids[0]] != nil && r.fleet.snapCanary[ids[1]] != nil
			r.fleet.mu.Unlock()
			if !paired {
				t.Fatal("expected distinct snapshots, markers, owners and reservations")
			}
			if r.runAction(ctx, 3, "create") || !r.runAction(ctx, 3, "storage_pressure") {
				t.Fatal("reserved slots must block creation while an independent write proceeds")
			}
			dropped := 0
			if interrupt {
				dropped = 1
				abort()
			}
			close(b.release)
			wg.Wait()
			if r.fleet.pending != 0 || len(r.fleet.snapshots) != dropped || len(r.fleet.snapCanary) != dropped ||
				f.restores != 2-dropped || len(f.machines) != 5-dropped {
				t.Fatal("wrong reservations, tracked snapshots or forks after restore")
			}
			r.phase.Store(PhaseDrain)
			if left := r.drain(ctx); left != 0 || len(r.fleet.snapshots) != 0 || len(r.fleet.snapCanary) != 0 ||
				len(f.machines) != 0 || f.snapDeletes.Load() != 2 {
				t.Fatalf("incomplete cleanup: remaining=%d", left)
			}
			for _, id := range ids {
				if f.snapshots[id] != "deleted" {
					t.Fatal("snapshot survived drain")
				}
			}
			counts := map[string]int{}
			sources := map[string]bool{}
			var writer string
			events := eventsOf(t, cfg.OutputDirectory)
			info := RunInfo{Workers: 3, MaxMachines: r.Cfg.MaxMachines, SteadyStart: r.steadyClock.UTC(), DrainStart: time.Now().UTC(), Mix: Mix{SnapshotRestore: 1, StoragePressure: 1}}
			got := snapshotWaits(info, events)
			if got.Status != "measured" || got.Peak != 2-dropped || got.DuringPressure != 2-dropped {
				t.Fatalf("unexpected client overlap %+v", got)
			}
			for _, e := range events {
				if e.Action == "snapshot_create" {
					sources[e.Machine] = true
				}
				if e.Action == "storage_pressure" {
					writer = e.Machine
					// The barrier spans the entire command. Cancellation removes
					// one successful wait and therefore all credited pair time.
					want := time.Duration(0)
					if !interrupt {
						want = time.Duration(e.ClientWindow.End - e.ClientWindow.Start)
					}
					if got.OverlapDuringPressure != want || got.Overlap < want || interrupt && got.Overlap != 0 {
						t.Fatalf("unexpected pressure overlap %+v, want %s", got, want)
					}
				}
				if e.Outcome != "success" {
					if e.Action != "snapshot_create" || e.Error != "canceled" || e.Worker != 1 {
						t.Fatalf("unexpected failure %+v", e)
					}
					counts["canceled"]++
					continue
				}
				if e.Action == ActionCanaryVerify && e.Step == "snapshot_restore" {
					counts["verified"]++
				}
				counts[e.Action]++
			}
			if len(sources) != 2 || writer == "" || sources[writer] {
				t.Fatal("write did not target a third machine")
			}
			for action, want := range map[string]int{
				"storage_pressure": 1, "snapshot_create": 2 - dropped, "canceled": dropped,
				"snapshot_restore": 2 - dropped, "verified": 2 - dropped, "snapshot_delete": 2 - dropped,
				"drain_snapshot_delete": dropped, "drain_delete": 5 - dropped,
			} {
				if counts[action] != want {
					t.Errorf("%s=%d, want %d", action, counts[action], want)
				}
			}
		})
	}
}
