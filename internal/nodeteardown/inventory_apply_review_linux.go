package nodeteardown

import (
	"context"
	"os"
	"time"
)

type ordinaryApplyReview struct {
	review ordinaryAssignmentReview
	record ordinaryAssignmentRecord
}

type mixedApplyReview struct {
	review ordinaryAssignmentReview
	record ordinaryAssignmentRecord
}

type pairedApplyReview struct {
	record retainedPairedRecord
	signed inventoryExport
	review inventoryReview
	fetch  qualifiedPlanFetch
}

type inventoryApplyWindow struct{ issued, expires int64 }

// The caller has selected exactly one history. Take both bounds by value
// from independent custody before any lock or host callback can reuse it.
func selectedApplyWindow(ordinary *ordinaryApplyReview, paired *pairedApplyReview, mixed *mixedApplyReview) inventoryApplyWindow {
	var assignment *inventoryRevalidation
	switch {
	case ordinary != nil:
		assignment = ordinary.review.review.revalidation
	case mixed != nil:
		assignment = mixed.review.review.revalidation
	case paired != nil && paired.review.pairedRefresh != nil:
		e := paired.review.pairedRefresh.expected
		return inventoryApplyWindow{e.IssuedAt, e.ExpiresAt}
	}
	if assignment == nil {
		return inventoryApplyWindow{}
	}
	return inventoryApplyWindow{assignment.expected.IssuedAt, assignment.expected.ExpiresAt}
}

// The final locked host and journal observations can outlast the signed
// window even while a shorter monotonic caller deadline remains live.
func (w inventoryApplyWindow) confirm(ctx context.Context, fresh func() bool, clock func() time.Time) bool {
	if ctx == nil || w.issued <= 0 || w.expires <= w.issued {
		return false
	}
	deadline, ok := ctx.Deadline()
	if !ok || deadline.After(time.Unix(w.expires, 0)) {
		return false
	}
	live := func() bool {
		now := clock()
		return ctx.Err() == nil && now.Before(deadline) && w.issued <= now.Unix() && now.Unix() < w.expires
	}
	return live() && fresh() && live()
}

// compareInventoryBeforeApply exercises only the read-only part of apply.
// The caller supplies independent custody for exactly one history. Neither
// a receipt nor permission to continue survives release of the DATA lock.
func compareInventoryBeforeApply(ctx context.Context, env Environment, in ApplyInput, ordinary *ordinaryApplyReview, paired *pairedApplyReview) error {
	return compareSelectedInventoryBeforeApply(ctx, env, in, ordinary, paired, nil)
}

func compareSelectedInventoryBeforeApply(ctx context.Context, env Environment, in ApplyInput, ordinary *ordinaryApplyReview, paired *pairedApplyReview, mixed *mixedApplyReview) error {
	if !checkpointLive(ctx) || os.Geteuid() != 0 || (ordinary == nil && paired == nil && mixed == nil) ||
		ordinary != nil && (paired != nil || mixed != nil) || paired != nil && mixed != nil ||
		env.heldData != nil || env.InventoryRequest != nil || env.InventoryRequestSHA256 != "" || in.Decision == nil {
		return errInventoryPreview
	}
	window := selectedApplyWindow(ordinary, paired, mixed)
	request, err := freezeInventoryApplyRequest(in)
	if err != nil {
		return errInventoryPreview
	}
	decision := *request.Decision
	request.Decision = &decision
	a, lock, err := openApplyPreflight(ctx, env, request, true)
	if err != nil {
		return errInventoryPreview
	}
	defer a.fs.close()
	defer lock.Close()
	env.Lock = nil
	env.heldData, _ = lock.(*os.File)
	p := planner{ctx: ctx, fs: a.fs, env: env, layout: a.layout}
	fresh := func() bool {
		if !p.installationLockMatches(a.plan.Host) {
			return false
		}
		state, err := a.observeApplyState()
		return err == nil && state == journalAbsent && p.installationLockMatches(a.plan.Host)
	}
	if !fresh() {
		return errInventoryPreview
	}
	// The evidence selects no authority. Require agreement with the
	// independent choice before asking either verifier for a response.
	_, inventory := a.plan.inventoryEvidencePath()
	if inventory != (paired != nil || mixed != nil) || window != selectedApplyWindow(ordinary, paired, mixed) {
		return errInventoryPreview
	}
	if ordinary != nil {
		err = ordinary.review.checkBeforeApply(ctx, env, request, ordinary.record)
	} else if mixed != nil {
		err = mixed.checkBeforeApply(ctx, env, request)
	} else {
		err = checkRetainedPairedBeforeApply(ctx, env, request, paired.record, paired.signed, paired.review, paired.fetch)
	}
	if err != nil || !window.confirm(ctx, fresh, time.Now) {
		return errInventoryPreview
	}
	return nil
}
