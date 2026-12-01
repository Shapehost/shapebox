//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/vmm/firecracker"
)

// timedPauser advances the test clock inside each Firecracker call, so the
// stage that encloses the call is the one that gains its time.
type timedPauser struct {
	clock    *suspendTestClock
	pause    time.Duration
	snapshot time.Duration
	err      error
}

func (p timedPauser) Pause(context.Context) error {
	p.clock.at = p.clock.at.Add(p.pause)
	return nil
}
func (p timedPauser) CreateFullSnapshot(context.Context, firecracker.SnapshotPaths) error {
	p.clock.at = p.clock.at.Add(p.snapshot)
	return p.err
}

// The snapshot create is timed on its own: Pause and the paused check are
// "pause", the PUT /snapshot/create alone is "snapshot_create", and a create
// that fails (the CKP-105 class) ends the timing in snapshot_create with the
// time it took.
func TestCheckpointSuspendTimingSnapshotCreateStage(t *testing.T) {
	cut := context.DeadlineExceeded
	for _, tc := range []struct {
		name     string
		err      error
		outcome  string
		stage    string
		stages   []string
		snapshot time.Duration
	}{
		{"completed", nil, SuspendOutcomeCompleted, SuspendStageCaptureCopy, []string{SuspendStageDispatch, SuspendStagePause, SuspendStageSnapshotCreate, SuspendStageCaptureCopy}, 7 * time.Second},
		{"cut", cut, SuspendOutcomeFailed, SuspendStageSnapshotCreate, []string{SuspendStageDispatch, SuspendStagePause, SuspendStageSnapshotCreate}, 29 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clock := &suspendTestClock{at: time.Unix(5000, 0)}
			got, calls := observedTiming(t, context.Background(), clock, func(ctx context.Context) error {
				e := pauseAndSnapshot(ctx, timedPauser{clock: clock, pause: 3 * time.Second, snapshot: tc.snapshot, err: tc.err}, func(context.Context) error {
					clock.at = clock.at.Add(time.Second)
					return nil
				}, func() error { return nil }, firecracker.SnapshotPaths{MemoryPath: "/m.bin", StatePath: "/s.bin"})
				if !errors.Is(e, tc.err) {
					t.Fatalf("error %v, want %v", e, tc.err)
				}
				suspendTimerFrom(ctx).finish(e)
				return e
			})
			if calls != 1 || got.Outcome != tc.outcome || got.Stage != tc.stage || !reflect.DeepEqual(stageNames(got), tc.stages) {
				t.Fatalf("timing %+v", got)
			}
			if d, _ := got.StageDuration(SuspendStagePause); d != 4*time.Second {
				t.Fatalf("pause %v, want Pause plus the paused check (4s)", d)
			}
			if d, _ := got.StageDuration(SuspendStageSnapshotCreate); d != tc.snapshot {
				t.Fatalf("snapshot_create %v, want %v", d, tc.snapshot)
			}
			if got.Total != 4*time.Second+tc.snapshot {
				t.Fatalf("total %v", got.Total)
			}
		})
	}
}

// The real manager suspend reports every manager stage once, in order, as
// completed, and an exact replay of the same command reports replayed.
func TestCheckpointSuspendTimingRealSuspendAndReplay(t *testing.T) {
	x := retainedSourceRunning(t)
	var got []SuspendTiming
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	observed := WithSuspendTimingObserver(ctx, func(s SuspendTiming) { got = append(got, s) })
	suspended, err := x.m.suspend(observed, x.suspend, x.observe)
	if err != nil || !suspended.ValidFor(x.suspend) {
		t.Fatal("suspend", err)
	}
	if len(got) != 1 {
		t.Fatalf("%d timings after one suspend", len(got))
	}
	// The fake backend's capture does not pause or snapshot, so the
	// Firecracker stages are absent here (TestCheckpointSuspendTimingSnapshotCreateStage).
	want := []string{SuspendStageDispatch, SuspendStageLockWait, SuspendStageAdmission, SuspendStageCapturePrepare, SuspendStagePublish, SuspendStageSourceExit, SuspendStageReceipt}
	s := got[0]
	if s.Outcome != SuspendOutcomeCompleted || s.Stage != SuspendStageReceipt || !reflect.DeepEqual(stageNames(s), want) {
		t.Fatalf("timing %+v, want completed with stages %v", s, want)
	}
	var sum time.Duration
	for _, st := range s.Stages {
		sum += st.Duration
	}
	if sum != s.Total || s.Total <= 0 || !s.HasDeadline || s.GrantBudget <= 0 || s.GrantBudget > 30*time.Second {
		t.Fatalf("total %v, stage sum %v, budget %v", s.Total, sum, s.GrantBudget)
	}
	replayed, err := x.m.suspend(WithSuspendTimingObserver(ctx, func(s SuspendTiming) { got = append(got, s) }), x.suspend, x.observe)
	if err != nil || replayed.Manifest.SHA256() != suspended.Manifest.SHA256() {
		t.Fatal("replay", err)
	}
	if len(got) != 2 || got[1].Outcome != SuspendOutcomeReplayed || got[1].Stage != SuspendStageAdmission {
		t.Fatalf("replay timing %+v", got)
	}
	if x.b.captures != 1 {
		t.Fatalf("replay captured again: %d", x.b.captures)
	}
}
