//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package serviceinstall

import (
	"context"
	"sync/atomic"

	"golang.org/x/sys/unix"
)

// This barrier carries no installer evidence. The two processes read the
// same durable node_verified record independently. Keep the authenticated
// child and DATA holder alive while the operator finishes its own receipt
// and the supervisor performs the last live generation and identity checks.
const ins01ConfirmMeasurement = "verified-node-measurement-v1"

func (h *ins01StageHolders) verifiedNode(ctx context.Context) (bool, error) {
	return h.verifiedEntry(ctx, nodeVerifiedName)
}

func (h *ins01StageHolders) verifiedEntry(ctx context.Context, name string) (bool, error) {
	if name != nodeStartedName && name != nodeVerifiedName && (!INS01RollbackPair || name != "receipt.json") {
		return false, ErrRecoveryRequired
	}
	if h == nil || h.lost.Load() || h.state.data == nil || !validHash(h.reviewed) || upgradeReviewExpired(ctx) {
		return false, ErrRecoveryRequired
	}
	path := "service-upgrade/0001-" + h.reviewed + "/" + name
	fd, err := unix.Openat2(int(h.state.data.Fd()), path, &unix.OpenHow{Flags: unix.O_PATH | unix.O_CLOEXEC, Resolve: drainResolve | unix.RESOLVE_NO_XDEV})
	if err == unix.ENOENT {
		return false, nil
	}
	if err != nil {
		return false, ErrRecoveryRequired
	}
	var st unix.Stat_t
	err = unix.Fstat(fd, &st)
	if unix.Close(fd) != nil || err != nil || st.Mode != unix.S_IFREG|0600 || st.Nlink != 1 || st.Uid != 0 || st.Gid != 0 || st.Size == 0 || st.Size > 16<<10 || upgradeReviewExpired(ctx) {
		return false, ErrRecoveryRequired
	}
	return true, nil
}

func (h *ins01StageHolders) forwardHeld(ctx context.Context) bool {
	if h == nil || h.live == nil || h.lost.Load() || h.data.Load() == nil || h.agent.Load() == nil || upgradeReviewExpired(ctx) {
		return false
	}
	o := h.stage.Load()
	return o != nil && o.retired.Load() && o.admissionClosed.Load() && !o.failed.Load() && h.live(ctx) == nil && h.held(ctx, false) && !h.lost.Load() && !upgradeReviewExpired(ctx)
}

type ins01InstallerBarrier struct {
	progress                    ins01RollbackProgress
	window                      atomic.Pointer[ins01ReleaseWindow]
	guard                       *ins01StageHolders
	exchange                    *ins01Exchange
	starting, sampled           atomic.Bool
	entered, used, passed, lost atomic.Bool
	rollback                    atomic.Pointer[ins01RollbackReadback]
}

func (b *ins01InstallerBarrier) exclusive(ctx context.Context) (err error) {
	if b == nil || b.guard == nil || b.guard.live == nil || b.exchange == nil || ctx == nil || b.lost.Load() {
		return ErrRecoveryRequired
	}
	h := b.guard
	defer func() {
		if err != nil {
			b.lost.Store(true)
		}
	}()
	if h.live(ctx) != nil {
		return ErrRecoveryRequired
	}
	b.entered.Store(true)
	if b.passed.Load() {
		if !INS01RollbackPair {
			return b.window.Load().after(ctx, b.awaitQualification)
		}
		return nil
	}
	if INS01RollbackPair {
		return b.rollbackExclusive(ctx)
	}
	o := h.stage.Load()
	if o == nil || !o.retired.Load() {
		return nil
	}
	if !INS01RollbackPair && !b.sampled.Load() {
		return b.start(ctx)
	}
	ready, err := h.verifiedNode(ctx)
	if err != nil || !ready {
		return err
	}
	if !h.forwardHeld(ctx) || !b.used.CompareAndSwap(false, true) {
		return ErrRecoveryRequired
	}
	q := ins01LaunchChallenge{Role: ins01ConfirmMeasurement, Reviewed: h.reviewed}
	_, err = ins01Call(ctx, b.exchange, false, q, func(a ins01LaunchAnswer) bool {
		return a.Query == q && a.Head == nil && a.Inventory == nil && a.Signature == nil
	})
	if err != nil || !h.forwardHeld(ctx) || b.lost.Load() {
		return ErrRecoveryRequired
	}
	if !INS01RollbackPair {
		until, ok := ctx.Deadline()
		if !ok || ctx.Done() == nil || upgradeReviewExpired(ctx) || !b.window.CompareAndSwap(nil, &ins01ReleaseWindow{done: ctx.Done(), until: until}) {
			return ErrRecoveryRequired
		}
	}
	b.passed.Store(true)
	return nil
}

type ins01SupervisorBarrier struct {
	qualification *ins01QualificationTurn
	start         *ins01StartTurn
	arrived       chan struct{}
	measured      chan struct{}
	used          atomic.Bool
	rollback      ins01RollbackMeasurement
}

func (s *ins01LaunchSession) answer(ctx context.Context, q ins01LaunchChallenge) (ins01LaunchAnswer, error) {
	var zero ins01LaunchAnswer
	if s == nil || s.timeline == nil || s.timeline.draft == nil || ctx == nil || s.failed.Load() || s.ended.Load() || upgradeReviewExpired(ctx) {
		return zero, s.fail()
	}
	d := s.timeline.draft
	if ins01ChildFailure(q.Role) {
		if validHash(d.reviewed) && q == (ins01LaunchChallenge{Role: q.Role, Reviewed: d.reviewed}) {
			s.phase = q.Role
		}
		return zero, s.fail()
	}
	if q.Role == ins01RollbackPosted || q.Role == ins01RollbackQualified {
		return s.answerRollbackProgress(ctx, q)
	}
	if q.Role == ins01ConfirmRollbackMeasurement {
		s.phase = "measurement"
		return s.rollbackAnswer(ctx, q)
	}
	if INS01RollbackPair && q.Role == ins01ConfirmMeasurement {
		return zero, s.fail()
	}
	if q.Role == ins01ConfirmQualification {
		return s.answerQualification(ctx, q)
	}
	if q.Role == ins01ConfirmStart {
		return s.answerStart(ctx, q)
	}
	if q.Role != ins01ConfirmMeasurement {
		if q.Role == "issuer" || q.Role == "inventory" {
			s.phase = q.Role
		}
		response, err := d.answer(ctx, q)
		if err == nil && len(s.replies) < 5 {
			if q.Role == "issuer" {
				s.replies += "I"
			} else if q.Role == "inventory" {
				s.replies += "C"
			}
		}
		return response, err
	}
	s.phase = "measurement"
	b := s.barrier
	h := s.holder.Load()
	if b == nil || !INS01RollbackPair && (b.start == nil || !b.start.finished.Load() || b.start.refusal.Load() != nil) || b.arrived == nil || b.measured == nil || q != (ins01LaunchChallenge{Role: ins01ConfirmMeasurement, Reviewed: d.reviewed}) ||
		!b.used.CompareAndSwap(false, true) || !h.forwardHeld(ctx) || h.stage.Load() != s.timeline.stage.Load() {
		return zero, s.fail()
	}
	if ready, err := h.verifiedNode(ctx); err != nil || !ready {
		return zero, s.fail()
	}
	close(b.arrived)
	select {
	case <-ctx.Done():
		return zero, s.fail()
	case <-b.measured:
	}
	if ready, err := h.verifiedNode(ctx); err != nil || !ready || !h.forwardHeld(ctx) || s.failed.Load() {
		return zero, s.fail()
	}
	return ins01LaunchAnswer{Query: q}, nil
}
