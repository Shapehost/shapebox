//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package serviceinstall

import (
	"context"
	"sync/atomic"
	"time"
)

// The installed helper admits only one generation read at a time. Stop
// the installer after it syncs node_started, before it accepts the node.
// The supervisor must take a fresh sample here and again at node_verified.
// Neither barrier transfers measurements or heartbeat authority.
const ins01ConfirmStart = "installed-node-started-v1"

type ins01StartTurn struct {
	arrived, measured            chan struct{}
	requested, reading, finished atomic.Bool
	captured                     atomic.Bool
	refusal                      atomic.Pointer[string]
	recorder                     ins01ForwardRecorder
}

func newINS01StartTurn() *ins01StartTurn {
	return &ins01StartTurn{arrived: make(chan struct{}), measured: make(chan struct{})}
}

// Preserve only the first fixed diagnostic. It never authorizes a step.
func (t *ins01StartTurn) reject(label string) bool {
	if t != nil {
		t.refusal.CompareAndSwap(nil, &label)
	}
	return false
}

func (t *ins01StartTurn) wait(ctx context.Context, protected func(context.Context) error) bool {
	if t == nil {
		return true // standalone observation
	}
	if t.arrived == nil || t.measured == nil || protected == nil || t.finished.Load() {
		return false
	}
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	for !upgradeReviewExpired(ctx) {
		if protected(ctx) != nil {
			return false
		}
		select {
		case <-ctx.Done():
			return false
		case <-t.arrived:
			return t.requested.Load() && !t.finished.Load() && !upgradeReviewExpired(ctx) && protected(ctx) == nil && t.reading.CompareAndSwap(false, true)
		case <-ticker.C:
		}
	}
	return false
}

func (t *ins01StartTurn) finish(ctx context.Context) bool {
	if t == nil || t.measured == nil || !t.requested.Load() || !t.reading.Load() || t.refusal.Load() != nil || upgradeReviewExpired(ctx) || !t.finished.CompareAndSwap(false, true) {
		return false
	}
	close(t.measured)
	return true
}

func (h *ins01StageHolders) startHeld(ctx context.Context) bool {
	if !h.forwardHeld(ctx) {
		return false
	}
	started, err := h.verifiedEntry(ctx, nodeStartedName)
	if err != nil || !started {
		return false
	}
	ready, err := h.verifiedNode(ctx)
	return err == nil && !ready && h.forwardHeld(ctx)
}

func (b *ins01InstallerBarrier) start(ctx context.Context) error {
	h := b.guard
	ready, err := h.verifiedNode(ctx)
	if err != nil || ready {
		return ErrRecoveryRequired
	}
	started, err := h.verifiedEntry(ctx, nodeStartedName)
	if err != nil || !started {
		return err
	}
	if !b.starting.CompareAndSwap(false, true) || !h.startHeld(ctx) {
		return ErrRecoveryRequired
	}
	q := ins01LaunchChallenge{Role: ins01ConfirmStart, Reviewed: h.reviewed}
	_, err = ins01Call(ctx, b.exchange, false, q, func(a ins01LaunchAnswer) bool {
		return a.Query == q && a.Head == nil && a.Inventory == nil && a.Signature == nil
	})
	if err != nil || !h.startHeld(ctx) || b.lost.Load() {
		return ErrRecoveryRequired
	}
	b.sampled.Store(true)
	return nil
}

func (s *ins01LaunchSession) answerStart(ctx context.Context, q ins01LaunchChallenge) (ins01LaunchAnswer, error) {
	var zero ins01LaunchAnswer
	b := s.barrier
	h := s.holder.Load()
	if INS01RollbackPair || b == nil || b.start == nil || b.used.Load() ||
		q != (ins01LaunchChallenge{Role: ins01ConfirmStart, Reviewed: s.timeline.draft.reviewed}) ||
		!validHash(q.Reviewed) || !h.startHeld(ctx) || h.stage.Load() != s.timeline.stage.Load() || h.reviewed != q.Reviewed {
		return zero, s.fail()
	}
	t := b.start
	if t.arrived == nil || t.measured == nil || t.finished.Load() || !t.requested.CompareAndSwap(false, true) {
		return zero, s.fail()
	}
	close(t.arrived)
	select {
	case <-ctx.Done():
		return zero, s.fail()
	case <-t.measured:
	}
	if !t.finished.Load() || t.refusal.Load() != nil || b.used.Load() || !h.startHeld(ctx) || h.stage.Load() != s.timeline.stage.Load() || s.failed.Load() {
		return zero, s.fail()
	}
	return ins01LaunchAnswer{Query: q}, nil
}
