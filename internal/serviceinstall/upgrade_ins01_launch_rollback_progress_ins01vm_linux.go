//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package serviceinstall

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// During the first POST and its subsequent qualification the restored
// node itself needs the one generation/smoke slot. Schedule our samples
// around those operations. Neither rendezvous transfers authorization,
// a measurement, an invocation, or the operator's confirmation.
const (
	ins01RollbackPosted    = "rollback-post-observed-v1"
	ins01RollbackQualified = "rollback-qualification-observed-v1"
)

type ins01RollbackWait func(context.Context, upgradegrant.RollbackHeartbeatRegistration, bool) error
type ins01RollbackInstallerKey struct{}

// The order is fixed on each side of the exchange. A failed operation
// consumes its turn. All calls retain the original replay and time limits.
type ins01RollbackProgress struct{ phase atomic.Uint32 }

func (p *ins01RollbackProgress) once(ctx context.Context, qualified bool, run func() error) error {
	var prior uint32
	if qualified {
		prior = 2
	}
	if p == nil || run == nil || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	if _, ok := ctx.Deadline(); !ok || !p.phase.CompareAndSwap(prior, prior+1) || run() != nil || upgradeReviewExpired(ctx) ||
		!p.phase.CompareAndSwap(prior+1, prior+2) {
		return ErrRecoveryRequired
	}
	return nil
}

// The signed services and the authenticated channel are unchanged. Only
// a paired rollback installer may wait for its own supervisor here.
func (l installedRollbackListener) Accept(ctx context.Context) (modernPeer, int, error) {
	if !INS01RollbackPair {
		return l.RollbackChannel.Accept(ctx)
	}
	if upgradeReviewExpired(ctx) {
		return nil, 0, ErrRecoveryRequired
	}
	b, _ := ctx.Value(ins01RollbackInstallerKey{}).(*ins01InstallerBarrier)
	if b == nil || !b.canWaitForNode(ctx) {
		return nil, 0, ErrRecoveryRequired
	}
	peer, pid, err := l.RollbackChannel.Accept(ctx)
	if err != nil || peer == nil {
		return nil, 0, ErrRecoveryRequired
	}
	return &ins01RollbackPeer{modernPeer: peer, barrier: b}, pid, nil
}

type ins01RollbackPeer struct {
	modernPeer
	barrier *ins01InstallerBarrier
}

func (p *ins01RollbackPeer) Authorize(ctx context.Context, pid int, id string) error {
	return p.wait(ctx, false, func() error { return p.modernPeer.Authorize(ctx, pid, id) })
}

func (p *ins01RollbackPeer) Release(ctx context.Context, c upgradegrant.RollbackHeartbeatConfirmation) error {
	return p.wait(ctx, true, func() error { return p.modernPeer.Release(ctx, c) })
}

func (b *ins01InstallerBarrier) canWaitForNode(ctx context.Context) bool {
	if b == nil || b.guard == nil || b.exchange == nil || !b.entered.Load() || b.used.Load() || b.lost.Load() || b.passed.Load() || upgradeReviewExpired(ctx) {
		return false
	}
	h := b.guard
	st := h.stage.Load()
	if h.live == nil || h.lost.Load() || !validHash(h.reviewed) || h.data.Load() == nil || h.agent.Load() == nil ||
		st == nil || st.failed.Load() || !st.admissionClosed.Load() || h.live(ctx) != nil || !h.held(ctx, false) {
		return false
	}
	present, err := h.verifiedEntry(ctx, "receipt.json")
	return err == nil && !present && !upgradeReviewExpired(ctx)
}

func (p *ins01RollbackPeer) wait(ctx context.Context, qualified bool, op func() error) error {
	if p == nil || p.modernPeer == nil || p.barrier == nil || !INS01RollbackPair || upgradeReviewExpired(ctx) || ctx.Value(ins01GenerationKey{}) == nil {
		return ErrRecoveryRequired
	}
	b := p.barrier
	return b.progress.once(ctx, qualified, func() error {
		return withUpgradeSample(ctx, func() error {
			if op == nil || !b.canWaitForNode(ctx) || op() != nil || !b.canWaitForNode(ctx) {
				return ErrRecoveryRequired
			}
			role := ins01RollbackPosted
			if qualified {
				role = ins01RollbackQualified
			}
			q := ins01LaunchChallenge{Role: role, Reviewed: b.guard.reviewed}
			_, err := ins01Call(ctx, b.exchange, false, q, func(a ins01LaunchAnswer) bool {
				return a.Query == q && a.Head == nil && a.Inventory == nil && a.Signature == nil
			})
			if err != nil || !b.canWaitForNode(ctx) {
				return ErrRecoveryRequired
			}
			return nil
		})
	})
}

// The observer already supplied the original registration. The installer
// can ask only for a turn against its one fixed plan. Its own evidence,
// the independent witness and the operator are still checked separately.
func (s *ins01LaunchSession) answerRollbackProgress(ctx context.Context, q ins01LaunchChallenge) (ins01LaunchAnswer, error) {
	var zero ins01LaunchAnswer
	if !INS01RollbackPair || s == nil || s.barrier == nil || s.observing(ctx) != nil ||
		(q.Role != ins01RollbackPosted && q.Role != ins01RollbackQualified) ||
		q != (ins01LaunchChallenge{Role: q.Role, Reviewed: s.timeline.draft.reviewed}) {
		return zero, s.fail()
	}
	b := s.barrier
	m := &b.rollback
	reg, sel := m.registration.Load(), m.selector.Load()
	intact := func() bool {
		return reg != nil && m.ready.Load() && !b.used.Load() && m.wait != nil && sel != nil &&
			reg.Valid() && reg.Binding.PlanSHA256 == q.Reviewed && sel.Registration() == *reg &&
			time.Now().Before(reg.Expires) && sel.Intact() && s.observing(ctx) == nil
	}
	qualified := q.Role == ins01RollbackQualified
	if !intact() || m.progress.once(ctx, qualified, func() error {
		return m.wait(ctx, *reg, qualified)
	}) != nil || !intact() {
		return zero, s.fail()
	}
	return ins01LaunchAnswer{Query: q}, nil
}
