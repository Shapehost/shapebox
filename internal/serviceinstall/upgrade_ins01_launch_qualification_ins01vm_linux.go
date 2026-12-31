//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package serviceinstall

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/shapehost/shapebox/internal/machines"
)

// On this signed pair the first smoke and a generation read share one
// admission slot. Hold the installer before its first receipt comparison.
// No probe or append is retried and no measurement crosses the relay.
const ins01ConfirmQualification = "installed-qualification-v1"

// run cancels its bounded node-health context on return. The first
// completion check runs on the live outer attempt. This transition only
// chooses where to pause. It is not evidence that the node qualified.
type ins01ReleaseWindow struct {
	done               <-chan struct{}
	until              time.Time
	entered, confirmed atomic.Bool
}

func (w *ins01ReleaseWindow) after(ctx context.Context, wait func(context.Context) error) error {
	if w == nil || w.done == nil || w.until.IsZero() || upgradeReviewExpired(ctx) || ctx.Done() == nil || ctx.Value(upgradeThawOnly{}) == true && !w.confirmed.Load() {
		return ErrRecoveryRequired
	}
	if ctx.Done() == w.done {
		if w.entered.Load() || !time.Now().Before(w.until) {
			return ErrRecoveryRequired
		}
		return nil
	}
	select {
	case <-w.done:
	default:
		return ErrRecoveryRequired
	}
	if w.confirmed.Load() {
		return nil
	}
	if wait == nil || !w.entered.CompareAndSwap(false, true) {
		return ErrRecoveryRequired
	}
	step, cancel := context.WithDeadline(ctx, w.until)
	defer cancel()
	if upgradeReviewExpired(step) || wait(step) != nil || upgradeReviewExpired(step) {
		return ErrRecoveryRequired
	}
	w.confirmed.Store(true)
	return nil
}

func (h *ins01StageHolders) qualificationHeld(ctx context.Context) bool {
	if !h.forwardHeld(ctx) {
		return false
	}
	ok, err := h.verifiedNode(ctx)
	return ok && err == nil && h.forwardHeld(ctx)
}

func (b *ins01InstallerBarrier) awaitQualification(ctx context.Context) error {
	h := b.guard
	if !h.qualificationHeld(ctx) {
		return ErrRecoveryRequired
	}
	q := ins01LaunchChallenge{Role: ins01ConfirmQualification, Reviewed: h.reviewed}
	_, err := ins01Call(ctx, b.exchange, false, q, func(a ins01LaunchAnswer) bool {
		return a.Query == q && a.Head == nil && a.Inventory == nil && a.Signature == nil
	})
	if err != nil || b.lost.Load() || !h.qualificationHeld(ctx) {
		return ErrRecoveryRequired
	}
	return nil
}

type ins01QualificationObserver = func(context.Context, machines.UpgradeHeartbeatEvidence, func(context.Context) error) error

type ins01QualificationTurn struct {
	observer ins01QualificationObserver
	gate     *ins01StartTurn
	released atomic.Bool
}

// The independent database reader establishes a baseline before release.
// Wait for the child's next check, then require a fresh accepted receipt
// for the same heartbeat. A cancelled or unused callback never unblocks it.
func (b *ins01SupervisorBarrier) qualify(ctx context.Context, e machines.UpgradeHeartbeatEvidence, protected func(context.Context) error) error {
	q := b.qualification
	if q == nil || q.observer == nil || q.gate == nil || b.start == nil || !b.start.finished.Load() || !b.used.Load() ||
		b.measured == nil || protected == nil || upgradeReviewExpired(ctx) || protected(ctx) != nil || e.Forward == nil || e.Rollback != nil {
		return ErrRecoveryRequired
	}
	t := q.gate
	release := func(step context.Context) error {
		if upgradeReviewExpired(ctx) || upgradeReviewExpired(step) || protected(step) != nil || !q.released.CompareAndSwap(false, true) {
			t.reject("qualification-release")
			return ErrRecoveryRequired
		}
		close(b.measured)
		if !t.wait(step, protected) || upgradeReviewExpired(ctx) || t.refusal.Load() != nil {
			t.reject("qualification-window")
			return ErrRecoveryRequired
		}
		return nil
	}
	if q.observer(ctx, e, release) != nil || !q.released.Load() || !t.reading.Load() {
		t.reject("qualification-witness")
		return ErrRecoveryRequired
	}
	if upgradeReviewExpired(ctx) || protected(ctx) != nil || !t.finish(ctx) {
		t.reject("qualification-finish")
		return ErrRecoveryRequired
	}
	return nil
}

// Capture the failed guard before stopping the peer goroutine. Cancellation
// of an outstanding SQL read must not replace the original failure.
func (s *ins01LaunchSession) rejectQualification(reason string) {
	if s == nil || s.barrier == nil || s.barrier.qualification == nil {
		return
	}
	t := s.barrier.qualification.gate
	if t != nil && t.reading.Load() && !t.finished.Load() {
		t.reject(reason)
	}
}

func (s *ins01LaunchSession) answerQualification(ctx context.Context, q ins01LaunchChallenge) (ins01LaunchAnswer, error) {
	var zero ins01LaunchAnswer
	b := s.barrier
	h := s.holder.Load()
	if INS01RollbackPair || b == nil || !b.used.Load() || b.qualification == nil || !b.qualification.released.Load() ||
		q != (ins01LaunchChallenge{Role: ins01ConfirmQualification, Reviewed: s.timeline.draft.reviewed}) ||
		!validHash(q.Reviewed) || !h.qualificationHeld(ctx) || h.stage.Load() != s.timeline.stage.Load() || h.reviewed != q.Reviewed {
		return zero, s.fail()
	}
	t := b.qualification.gate
	if t == nil || t.arrived == nil || t.measured == nil || t.finished.Load() || t.refusal.Load() != nil ||
		!t.requested.CompareAndSwap(false, true) {
		return zero, s.fail()
	}
	close(t.arrived)
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for s.observing(ctx) == nil {
		select {
		case <-ctx.Done():
			s.rejectQualification("qualification-cancel")
			return zero, s.fail()
		case <-ticker.C:
		case <-t.measured:
			if !t.finished.Load() || t.refusal.Load() != nil || !h.qualificationHeld(ctx) || s.observing(ctx) != nil {
				return zero, s.fail()
			}
			return ins01LaunchAnswer{Query: q}, nil
		}
	}
	return zero, s.fail()
}
