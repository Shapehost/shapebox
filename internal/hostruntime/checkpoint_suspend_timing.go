package hostruntime

import (
	"context"
	"sync"
	"time"
)

// SuspendTimingVersion is the version of SuspendTiming and of the helper's
// checkpoint_suspend_timing journal event built from it.
const SuspendTimingVersion = 1

// Suspend timing stages, in the order a suspend enters them. A stage lasts
// until the next one is entered or the suspend returns, so the last stage of a
// failed suspend is the one it failed in, with the time spent there. dispatch
// is the time from the observer's start to the manager (the fleet's admission
// in an installed helper); the stages always sum to Total.
const (
	SuspendStageDispatch       = "dispatch"
	SuspendStageLockWait       = "lock_wait"
	SuspendStageAdmission      = "admission"
	SuspendStageCapturePrepare = "capture_prepare"
	SuspendStagePause          = "pause"
	SuspendStageSnapshotCreate = "snapshot_create"
	SuspendStageCaptureCopy    = "capture_copy"
	SuspendStagePublish        = "publish"
	SuspendStageSourceExit     = "source_exit"
	SuspendStageReceipt        = "receipt"
)

// SuspendStages lists every stage name in entry order.
var SuspendStages = []string{SuspendStageDispatch, SuspendStageLockWait, SuspendStageAdmission, SuspendStageCapturePrepare, SuspendStagePause, SuspendStageSnapshotCreate, SuspendStageCaptureCopy, SuspendStagePublish, SuspendStageSourceExit, SuspendStageReceipt}

// Suspend timing outcomes.
const (
	SuspendOutcomeCompleted = "completed"
	SuspendOutcomeReplayed  = "replayed"
	SuspendOutcomeFailed    = "failed"
)

// SuspendTimingStage is the wall time one suspend spent in one stage.
type SuspendTimingStage struct {
	Name     string
	Duration time.Duration
}

// SuspendTiming is the helper-local wall-time breakdown of one checkpoint
// suspend (C5 of the M5 exit-gate audit, CKP-105). It is diagnostic only: it
// never crosses the node or CP wire, is never persisted and authorizes
// nothing. GrantBudget is the time the caller's deadline (the suspend grant,
// at most 30 s) left when the suspend began; HasDeadline is false without one.
type SuspendTiming struct {
	Version     int
	Outcome     string
	Stage       string
	HasDeadline bool
	GrantBudget time.Duration
	Total       time.Duration
	Stages      []SuspendTimingStage
}

// StageDuration returns the time spent in name and whether the suspend
// entered it.
func (t SuspendTiming) StageDuration(name string) (time.Duration, bool) {
	for _, s := range t.Stages {
		if s.Name == name {
			return s.Duration, true
		}
	}
	return 0, false
}

type suspendTimerKey struct{}

// suspendTimer records stage entries of one suspend. Every method is safe on a
// nil timer, so the capture path needs no branch when no observer is set.
type suspendTimer struct {
	mu        sync.Mutex
	now       func() time.Time
	observe   func(SuspendTiming)
	start     time.Time
	deadline  time.Time
	has       bool
	stage     string
	entered   time.Time
	stages    []SuspendTimingStage
	replayed  bool
	finished  bool
}

// WithSuspendTimingObserver returns a context under which one Suspend reports
// its SuspendTiming to observe exactly once, when it returns. Set the grant
// deadline on ctx first: the budget is read from ctx here.
func WithSuspendTimingObserver(ctx context.Context, observe func(SuspendTiming)) context.Context {
	return withSuspendTimer(ctx, time.Now, observe)
}

func withSuspendTimer(ctx context.Context, now func() time.Time, observe func(SuspendTiming)) context.Context {
	if observe == nil {
		return ctx
	}
	t := &suspendTimer{now: now, observe: observe, start: now()}
	t.stage, t.entered = SuspendStageDispatch, t.start
	t.deadline, t.has = ctx.Deadline()
	return context.WithValue(ctx, suspendTimerKey{}, t)
}

func suspendTimerFrom(ctx context.Context) *suspendTimer {
	t, _ := ctx.Value(suspendTimerKey{}).(*suspendTimer)
	return t
}

// enter closes the current stage and opens name. A stage entered twice keeps
// one entry with the summed time.
func (t *suspendTimer) enter(name string) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.finished {
		return
	}
	at := t.now()
	t.closeLocked(at)
	t.stage, t.entered = name, at
}

func (t *suspendTimer) closeLocked(at time.Time) {
	if t.stage == "" {
		return
	}
	d := at.Sub(t.entered)
	if d < 0 {
		d = 0
	}
	for i := range t.stages {
		if t.stages[i].Name == t.stage {
			t.stages[i].Duration += d
			return
		}
	}
	t.stages = append(t.stages, SuspendTimingStage{Name: t.stage, Duration: d})
}

func (t *suspendTimer) replay() {
	if t == nil {
		return
	}
	t.mu.Lock()
	t.replayed = true
	t.mu.Unlock()
}

// finish reports once. err decides the outcome: any error is failed, and a
// suspend that returned an existing receipt is replayed.
func (t *suspendTimer) finish(err error) {
	if t == nil {
		return
	}
	t.mu.Lock()
	if t.finished {
		t.mu.Unlock()
		return
	}
	t.finished = true
	at := t.now()
	t.closeLocked(at)
	out := SuspendTiming{Version: SuspendTimingVersion, Outcome: SuspendOutcomeCompleted, Stage: t.stage, HasDeadline: t.has, Total: at.Sub(t.start), Stages: append([]SuspendTimingStage(nil), t.stages...)}
	if out.Total < 0 {
		out.Total = 0
	}
	if t.has {
		if out.GrantBudget = t.deadline.Sub(t.start); out.GrantBudget < 0 {
			out.GrantBudget = 0
		}
	}
	switch {
	case err != nil:
		out.Outcome = SuspendOutcomeFailed
	case t.replayed:
		out.Outcome = SuspendOutcomeReplayed
	}
	observe := t.observe
	t.mu.Unlock()
	observe(out)
}
