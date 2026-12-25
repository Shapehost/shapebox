package nodeteardown

import (
	"context"
	"os"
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
	if inventory != (paired != nil || mixed != nil) {
		return errInventoryPreview
	}
	if ordinary != nil {
		err = ordinary.review.checkBeforeApply(ctx, env, request, ordinary.record)
	} else if mixed != nil {
		err = mixed.checkBeforeApply(ctx, env, request)
	} else {
		err = checkRetainedPairedBeforeApply(ctx, env, request, paired.record, paired.signed, paired.review, paired.fetch)
	}
	if err != nil || !fresh() {
		return errInventoryPreview
	}
	return nil
}
