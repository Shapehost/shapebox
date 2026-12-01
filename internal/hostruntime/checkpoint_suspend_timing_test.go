package hostruntime

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"
)

// suspendTestClock advances by step on every read, so each stage entry is a
// distinct, known instant.
type suspendTestClock struct {
	at   time.Time
	step time.Duration
}

func (c *suspendTestClock) now() time.Time {
	t := c.at
	c.at = c.at.Add(c.step)
	return t
}

func observedTiming(t *testing.T, ctx context.Context, clock *suspendTestClock, run func(context.Context) error) (SuspendTiming, int) {
	t.Helper()
	var got SuspendTiming
	calls := 0
	ctx = withSuspendTimer(ctx, clock.now, func(s SuspendTiming) { got = s; calls++ })
	_ = run(ctx)
	return got, calls
}

func stageNames(s SuspendTiming) []string {
	var out []string
	for _, x := range s.Stages {
		out = append(out, x.Name)
	}
	return out
}

func TestCheckpointSuspendTimingStagesSumToTotal(t *testing.T) {
	clock := &suspendTestClock{at: time.Unix(1000, 0), step: time.Second}
	deadline := time.Unix(1030, 0)
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	got, calls := observedTiming(t, ctx, clock, func(ctx context.Context) error {
		timer := suspendTimerFrom(ctx)
		for _, s := range SuspendStages[1:] {
			timer.enter(s)
		}
		timer.finish(nil)
		timer.finish(errors.New("second finish is ignored"))
		timer.enter(SuspendStagePause)
		return nil
	})
	if calls != 1 {
		t.Fatalf("observer called %d times, want once", calls)
	}
	if got.Version != SuspendTimingVersion || got.Outcome != SuspendOutcomeCompleted || got.Stage != SuspendStageReceipt {
		t.Fatalf("timing %+v", got)
	}
	if !reflect.DeepEqual(stageNames(got), SuspendStages) {
		t.Fatalf("stages %v, want %v", stageNames(got), SuspendStages)
	}
	var sum time.Duration
	for _, s := range got.Stages {
		if s.Duration != time.Second {
			t.Fatalf("stage %s lasted %v, want 1s", s.Name, s.Duration)
		}
		sum += s.Duration
	}
	if got.Total != sum || got.Total != time.Duration(len(SuspendStages))*time.Second {
		t.Fatalf("total %v, stage sum %v", got.Total, sum)
	}
	// The budget is the deadline minus the observer's start (t=1000).
	if !got.HasDeadline || got.GrantBudget != 30*time.Second {
		t.Fatalf("budget %v (has %v), want 30s", got.GrantBudget, got.HasDeadline)
	}
	if d, ok := got.StageDuration(SuspendStageSnapshotCreate); !ok || d != time.Second {
		t.Fatalf("snapshot_create %v %v", d, ok)
	}
	if _, ok := (SuspendTiming{}).StageDuration(SuspendStageSnapshotCreate); ok {
		t.Fatal("an empty timing reports a stage")
	}
}

func TestCheckpointSuspendTimingFailedStageAndReplay(t *testing.T) {
	cut := errors.New("snapshot create cut")
	for _, tc := range []struct {
		name    string
		run     func(*suspendTimer) error
		outcome string
		stage   string
		stages  []string
	}{
		{"failed in snapshot create", func(x *suspendTimer) error {
			x.enter(SuspendStageLockWait)
			x.enter(SuspendStageAdmission)
			x.enter(SuspendStagePause)
			x.enter(SuspendStageSnapshotCreate)
			return cut
		}, SuspendOutcomeFailed, SuspendStageSnapshotCreate, []string{SuspendStageDispatch, SuspendStageLockWait, SuspendStageAdmission, SuspendStagePause, SuspendStageSnapshotCreate}},
		{"replayed receipt", func(x *suspendTimer) error {
			x.enter(SuspendStageLockWait)
			x.enter(SuspendStageAdmission)
			x.replay()
			return nil
		}, SuspendOutcomeReplayed, SuspendStageAdmission, []string{SuspendStageDispatch, SuspendStageLockWait, SuspendStageAdmission}},
		{"replay check then failure", func(x *suspendTimer) error {
			x.enter(SuspendStageAdmission)
			x.replay()
			return cut
		}, SuspendOutcomeFailed, SuspendStageAdmission, []string{SuspendStageDispatch, SuspendStageAdmission}},
		{"stage re-entered is summed", func(x *suspendTimer) error {
			x.enter(SuspendStagePause)
			x.enter(SuspendStageSnapshotCreate)
			x.enter(SuspendStagePause)
			return nil
		}, SuspendOutcomeCompleted, SuspendStagePause, []string{SuspendStageDispatch, SuspendStagePause, SuspendStageSnapshotCreate}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clock := &suspendTestClock{at: time.Unix(2000, 0), step: 2 * time.Second}
			got, calls := observedTiming(t, context.Background(), clock, func(ctx context.Context) error {
				x := suspendTimerFrom(ctx)
				err := tc.run(x)
				x.finish(err)
				return err
			})
			if calls != 1 || got.Outcome != tc.outcome || got.Stage != tc.stage || !reflect.DeepEqual(stageNames(got), tc.stages) {
				t.Fatalf("timing %+v (calls %d), want outcome %s stage %s stages %v", got, calls, tc.outcome, tc.stage, tc.stages)
			}
			if got.HasDeadline || got.GrantBudget != 0 {
				t.Fatalf("no deadline, but budget %v (has %v)", got.GrantBudget, got.HasDeadline)
			}
			if tc.name == "stage re-entered is summed" {
				if d, _ := got.StageDuration(SuspendStagePause); d != 4*time.Second {
					t.Fatalf("pause %v, want both entries summed (4s)", d)
				}
			}
			if tc.name == "failed in snapshot create" {
				// The failing stage keeps the time spent in it before the error.
				if d, _ := got.StageDuration(SuspendStageSnapshotCreate); d != 2*time.Second {
					t.Fatalf("snapshot_create %v, want 2s", d)
				}
			}
		})
	}
}

func TestCheckpointSuspendTimingBudgetAndNilSafety(t *testing.T) {
	// A deadline already passed gives a zero budget, never a negative one.
	clock := &suspendTestClock{at: time.Unix(3000, 0), step: time.Millisecond}
	ctx, cancel := context.WithDeadline(context.Background(), time.Unix(2990, 0))
	defer cancel()
	got, _ := observedTiming(t, ctx, clock, func(ctx context.Context) error {
		suspendTimerFrom(ctx).finish(nil)
		return nil
	})
	if !got.HasDeadline || got.GrantBudget != 0 {
		t.Fatalf("expired budget %v (has %v)", got.GrantBudget, got.HasDeadline)
	}
	// Without an observer there is no timer, and every method is a no-op.
	plain := withSuspendTimer(context.Background(), clock.now, nil)
	if suspendTimerFrom(plain) != nil || WithSuspendTimingObserver(context.Background(), nil).Value(suspendTimerKey{}) != nil {
		t.Fatal("a timer without an observer")
	}
	var none *suspendTimer
	none.enter(SuspendStagePause)
	none.replay()
	none.finish(nil)
	// The timer reaches the capture through derived contexts.
	parent := WithSuspendTimingObserver(context.Background(), func(SuspendTiming) {})
	child, stop := context.WithCancel(parent)
	defer stop()
	if suspendTimerFrom(child) == nil || suspendTimerFrom(child) != suspendTimerFrom(parent) {
		t.Fatal("derived context lost the timer")
	}
}

// Every suspend the manager refuses at admission still reports its timing
// once, as failed in admission, and touches no backend.
func TestCheckpointSuspendTimingManagerAdmissionFailure(t *testing.T) {
	m, c, _, b := checkpointManagerFixture(t)
	m.closed = true
	var got []SuspendTiming
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	ctx = WithSuspendTimingObserver(ctx, func(s SuspendTiming) { got = append(got, s) })
	if _, e := m.Suspend(ctx, c); !errors.Is(e, ErrRecoveryRequired) {
		t.Fatalf("closed manager suspend: %v", e)
	}
	if b.calls != 0 || len(got) != 1 {
		t.Fatalf("backend calls %d, timings %d", b.calls, len(got))
	}
	s := got[0]
	if s.Outcome != SuspendOutcomeFailed || s.Stage != SuspendStageAdmission || !reflect.DeepEqual(stageNames(s), []string{SuspendStageDispatch, SuspendStageLockWait, SuspendStageAdmission}) {
		t.Fatalf("timing %+v", s)
	}
	if !s.HasDeadline || s.GrantBudget <= 29*time.Second || s.GrantBudget > 30*time.Second {
		t.Fatalf("budget %v", s.GrantBudget)
	}
	// Without an observer the same refusal reports nothing and still refuses.
	if _, e := m.Suspend(context.Background(), c); !errors.Is(e, ErrRecoveryRequired) {
		t.Fatalf("unobserved suspend: %v", e)
	}
}
