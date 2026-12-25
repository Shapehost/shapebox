package nodeteardown

import (
	"bytes"
	"context"
	"os"

	"github.com/shapehost/shapebox/internal/teardownproof"
)

// The operator supplies these independently of the signed export and the
// record being reopened. A successful comparison grants no apply authority.
type retainedPairedRecord struct {
	original                teardownproof.Installation
	installPath, recordPath string
	pin                     [32]byte
}

type qualifiedPlanFetch func(context.Context, [32]byte, teardownproof.PairedPlan, teardownproof.QualifiedClient) (teardownproof.PairedRevalidation, []byte, error)

// Reconstruct the blocked plan and its history without carrying a planner,
// candidate or descriptor from record creation into the new comparison.
func reviewRetainedPairedRecord(ctx context.Context, env Environment, in Input, record retainedPairedRecord, signed inventoryExport, review inventoryReview, local inventoryObservation, fetch qualifiedPlanFetch) error {
	if !checkpointLive(ctx) || os.Geteuid() != 0 || in.ownJournal != "" || in.Decision == nil ||
		env.InventoryRequest != nil || env.InventoryRequestSHA256 != "" || (env.Lock == nil) == (env.heldData == nil) ||
		record.pin == [32]byte{} || record.installPath == "" || record.recordPath == "" || record.installPath == record.recordPath ||
		record.original.NodeID != local.NodeID || record.original.PlanDigest != in.InstallPlan.Digest || record.original.PlanFile != in.InstallPlanFileSHA256 ||
		review.observe == nil || review.pairedRefresh == nil || !inventoryKeyPresent(review.pairedRefresh.key) || fetch == nil {
		return errInventoryPreview
	}
	refresh := *review.pairedRefresh
	refresh.key = bytes.Clone(refresh.key)
	review.pairedRefresh = &refresh
	// Retain the same authenticated observation checked by the three walks.
	// The final challenge independently checks both admins and current history.
	observe := review.observe
	var current inventoryAuthority
	review.observe = func(step context.Context) (inventoryAuthority, error) {
		a, err := observe(step)
		if err != nil || !inventoryKeyPresent(a.PublicKey) {
			return inventoryAuthority{}, errInventoryPreview
		}
		current = a
		current.PublicKey = bytes.Clone(a.PublicKey)
		return a, nil
	}
	blocked, err := buildWithLockedReview(ctx, env, in, func(p *planner, h Host, rebuild func() bool) error {
		if !p.installationLockMatches(h) {
			return errInventoryPreview
		}
		if _, err := p.reviewPairedInventoryLocked(signed, review, local, h, rebuild); err != nil || !p.installationLockMatches(h) {
			return errInventoryPreview
		}
		// Confirmation reopens both files and repeats the blocked build and
		// history walk on each side of the plan-specific challenge.
		if p.confirmQualifiedPairedPlan(ctx, h, record.installPath, record.recordPath, record.pin, record.original, refresh, current, fetch) != nil || !p.installationLockMatches(h) {
			return errInventoryPreview
		}
		return nil
	})
	if err != nil || blocked.Applicable || blocked.Digest == "" || !checkpointLive(ctx) {
		return errInventoryPreview
	}
	return nil
}
