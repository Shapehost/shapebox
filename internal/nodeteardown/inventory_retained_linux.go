package nodeteardown

import (
	"bytes"
	"context"
	"os"

	"github.com/shapehost/shapebox/internal/inventorycodec"
	"github.com/shapehost/shapebox/internal/serviceinstall"
	"github.com/shapehost/shapebox/internal/teardownproof"
)

// The operator supplies these independently of the signed export and the
// record being reopened. A successful comparison grants no apply authority.
type retainedPairedRecord struct {
	original                teardownproof.Installation
	installPath, recordPath string
	pin                     [32]byte
	qualification           inventoryQualification
	receipt                 string
	decision                []byte
}

type qualifiedPlanFetch func(context.Context, [32]byte, teardownproof.PairedPlan, teardownproof.QualifiedClient) (teardownproof.PairedRevalidation, []byte, error)

// Reconstruct the blocked plan and its history without carrying a planner,
// candidate or descriptor from record creation into the new comparison.
func reviewRetainedPairedRecord(ctx context.Context, env Environment, in Input, record retainedPairedRecord, signed inventoryExport, review inventoryReview, fetch qualifiedPlanFetch) error {
	if !checkpointLive(ctx) || os.Geteuid() != 0 || in.ownJournal != "" || in.Decision == nil ||
		env.InventoryRequest != nil || env.InventoryRequestSHA256 != "" || (env.Lock == nil) == (env.heldData == nil) ||
		record.pin == [32]byte{} || record.installPath == "" || record.recordPath == "" || record.installPath == record.recordPath ||
		!record.qualification.valid() || !hexDigest.MatchString(record.receipt) || len(record.decision) > MaxDecisionBytes ||
		record.original.PlanDigest != in.InstallPlan.Digest || record.original.PlanFile != in.InstallPlanFileSHA256 ||
		review.observe == nil || review.pairedRefresh == nil || !inventoryKeyPresent(review.pairedRefresh.key) || fetch == nil {
		return errInventoryPreview
	}
	record.decision = bytes.Clone(record.decision)
	decision, err := DecodeDecision(record.decision)
	if err != nil || decision != *in.Decision || FileSHA256(record.decision) != in.DecisionSHA256 || decision.NodeID != record.original.NodeID {
		return errInventoryPreview
	}
	in.Decision = &decision
	refresh := *review.pairedRefresh
	refresh.key = bytes.Clone(refresh.key)
	review.pairedRefresh = &refresh
	// Retain the same authenticated observation checked by the three walks.
	// The final challenge independently checks both admins and current history.
	observe := review.observe
	var current inventoryAuthority
	review.observe = func(step context.Context) (inventoryAuthority, error) {
		a, err := observe(step)
		if err != nil || a.Qualification != record.qualification || !inventoryKeyPresent(a.PublicKey) {
			return inventoryAuthority{}, errInventoryPreview
		}
		current = a
		current.PublicKey = bytes.Clone(a.PublicKey)
		return a, nil
	}
	blocked, err := buildWithLockedReview(ctx, env, in, func(p *planner, h Host, rebuild func() bool) error {
		// Identify the original installation before collecting its workspace
		// history or requesting any remote observations. Confirmation repeats
		// this comparison against the retained plan.
		installed := Plan{Host: h, Install: p.installation, CP: p.cp}
		if p.ip.SmokeProfile == nil || !p.pairedInstallationMatches(installed, record.original) {
			return errInventoryPreview
		}
		raw := p.profileBytes(serviceinstall.TeardownConfigRoot+"/smoke-profile.json", *p.ip.SmokeProfile)
		profile, err := inventorycodec.DecodeTeardownProfile(raw, maxConfigFile)
		if err != nil {
			return errInventoryPreview
		}
		pin, err := p.pinPairedRoot(h, profile.Workspace)
		if err != nil {
			return errInventoryPreview
		}
		defer pin.close()
		owners, err := pin.journalEvidence(p.ctx, profile, p.cp.NodeID, record.qualification, record.receipt)
		if err != nil || len(owners) == 0 || !p.installationLockMatches(h) {
			return errInventoryPreview
		}
		local := inventoryObservation{
			NodeID: p.cp.NodeID, Hostname: h.Hostname, MachineIDHash: h.MachineIDHash, InstallPlanSHA256: p.ip.Digest,
			AcceptedGenerationSHA256: owners[0].GenerationSHA256, Decision: record.decision, Owners: owners,
		}
		if !pairedDecisionMatches(p.cp, local) {
			return errInventoryPreview
		}
		if _, err := p.reviewPairedInventoryLocked(signed, review, local, h, rebuild); err != nil || !p.installationLockMatches(h) ||
			p.pairedOutput == nil || p.pairedOutput.root == nil || p.pairedOutput.acceptance.ReceiptSHA256 != record.receipt ||
			p.pairedOutput.root.mount != pin.mount || p.pairedOutput.root.descriptor.SHA256() != pin.descriptor.SHA256() {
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
