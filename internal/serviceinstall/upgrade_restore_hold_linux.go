package serviceinstall

import (
	"context"
	"reflect"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Construct only from the active writer's stopped registration and accepted
// kernel peer. protected rechecks exclusion, selector, releases, journal,
// identity and absence of pending and acknowledgement files. confirm comes
// exclusively from the independently authenticated operator coordinator.
type modernRollbackHold struct {
	baseline     nodeHealthBaseline
	dispatch     uint64
	helper       stoppedUpgradeUnits
	reader       nodeHealthReader
	live         runningReportReview
	protected    func(context.Context) error
	authorize    func(context.Context, int, string) error
	confirm      func(context.Context, runningUpgradeUnits) (upgradegrant.RollbackHeartbeatConfirmation, error)
	release      func(context.Context, upgradegrant.RollbackHeartbeatConfirmation) error
	window       nodeJournalWindow
	journal      string
	units        runningUpgradeUnits
	attempted    bool
	confirmation upgradegrant.RollbackHeartbeatConfirmation
}

func (h *modernRollbackHold) verify(ctx context.Context, proof upgradeHistoricalProof, plan upgradeJournalPlan, r upgradegrant.RollbackHeartbeatRegistration, pid int) (runningUpgradeUnits, error) {
	var zero runningUpgradeUnits
	if h == nil || h.attempted {
		return zero, ErrRecoveryRequired
	}
	h.attempted = true
	b, helper := h.baseline, h.helper
	if upgradeReviewExpired(ctx) || pid <= 1 || h.reader.clock == nil || h.protected == nil || h.authorize == nil || h.release == nil || h.confirm == nil ||
		!r.Valid() || r.Node != proof.NodeID || !r.Intent.Equal(proof.IntentTime) || !r.Expires.Equal(proof.CertificateExpires) ||
		r.Binding.PlanSHA256 != b.plan || r.Binding.AuthorizationSHA256 != plan.Binding.AuthorizationSHA256 ||
		r.Binding.FromReceiptSHA256 != proof.HeadReceiptSHA256 || plan.Binding.FromReceiptSHA256 != proof.HeadReceiptSHA256 ||
		r.SourceGeneration != proof.Generation.SHA256() || plan.Binding.GenerationSHA256 != r.SourceGeneration ||
		!b.matchesRestoredHelper(proof, helper, r.Generation) || b.remaining(h.dispatch) == 0 {
		return zero, ErrRecoveryRequired
	}
	reader := h.reader
	reader.clock = restartClock(reader.clock)
	now, err := reader.clock()
	if err != nil || now < h.dispatch || b.remaining(now) == 0 {
		return zero, ErrRecoveryRequired
	}
	step, cancel := context.WithTimeout(ctx, b.remaining(now))
	defer cancel()
	step, stop := context.WithDeadline(step, r.Expires)
	defer stop()
	intact := func() bool {
		if upgradeReviewExpired(step) || time.Now().Before(r.RollbackIntent) || h.protected(step) != nil {
			return false
		}
		at, e := reader.clock()
		return e == nil && b.remaining(at) > 0 && !upgradeReviewExpired(step)
	}
	var pinned runningUpgradeUnits
	accept := func(g hostruntime.GenerationObservation) bool {
		want := proof.Generation
		if g.SHA256 != r.Generation || g.Generation.CgroupInode == want.CgroupInode || !g.Generation.ValidQualificationGeneration() {
			return false
		}
		want.CgroupInode = g.Generation.CgroupInode
		return reflect.DeepEqual(want, g.Generation)
	}
	var window nodeJournalWindow
	var journal string
	capture := func(ctx context.Context, b nodeHealthBaseline, w nodeJournalWindow) (uint64, error) {
		return reader.checkWindow(ctx, b, w, func(checked nodeJournalWindow, raw []byte) error {
			ordered, err := checked.verifiedModernJournal(raw)
			if err != nil {
				return ErrRecoveryRequired
			}
			window, journal = checked, ordered
			return nil
		})
	}
	// Each comparison surrounds the generation and journal reads with both
	// process observations. Keep the same invocation across all three.
	sample := func() bool {
		if !intact() {
			return false
		}
		got, e := b.reviewWindow(step, proof, plan, reader, capture, func(current context.Context, inspect func(runningUpgradeUnits) error) (string, error) {
			return h.live.compareProcesses(current, proof.Installed, helper.bootID, helper.process.executable, accept, func(u runningUpgradeUnits) error {
				if u.node.MainPID != pid || u.node.started < h.dispatch || u.helper != helper.helper || u.forwarding != helper.forwarding ||
					u.process != helper.process || u.nodeProcess.start <= helper.process.start || pinned.node.MainPID != 0 && pinned != u {
					return ErrRecoveryRequired
				}
				pinned = u
				return inspect(u)
			})
		})
		return e == nil && got == r.Generation && intact()
	}
	if !sample() {
		return zero, ErrRecoveryRequired
	}
	invocation := pinned.node.invocation
	authorized := time.Now()
	if h.authorize(step, pid, invocation) != nil || !intact() {
		return zero, ErrRecoveryRequired
	}
	c, err := h.confirm(step, pinned)
	if err != nil || !c.Matches(r, invocation) || c.AcceptedAt.Before(authorized) || c.AcceptedAt.After(time.Now()) ||
		!sample() || h.release(step, c) != nil || !sample() {
		return zero, ErrRecoveryRequired
	}
	h.confirmation = canonicalRollbackConfirmation(c)
	h.units, h.window, h.journal = pinned, window, journal
	return pinned, nil
}
