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

type qualifiedPlanFetch func(context.Context, teardownproof.QualifiedPurpose, [32]byte, teardownproof.PairedPlan, teardownproof.QualifiedClient) (teardownproof.PairedRevalidation, []byte, error)

// Reconstruct the blocked plan and its history without carrying a planner,
// candidate or descriptor from record creation into the new comparison.
func reviewRetainedPairedRecord(ctx context.Context, env Environment, in Input, record retainedPairedRecord, signed inventoryExport, review inventoryReview, fetch qualifiedPlanFetch) error {
	return compareRetainedPairedRecord(ctx, env, in, record, signed, review, fetch, nil)
}

// Freeze the selected file before any observation or authority callback.
// Check-only and interrupted requests cannot start a fresh comparison.
func freezeInventoryApplyRequest(in ApplyInput) (ApplyInput, error) {
	if in.Check || in.ownJournal != "" || in.Confirm == "" || len(in.PlanBytes) == 0 || len(in.PlanBytes) > MaxPlanBytes {
		return ApplyInput{}, errInventoryPreview
	}
	in.PlanBytes = bytes.Clone(in.PlanBytes)
	if FileSHA256(in.PlanBytes) != in.PlanSHA256 {
		return ApplyInput{}, errInventoryPreview
	}
	return in, nil
}

// Only the caller holding the original DATA lock may request this fresh
// comparison. It must keep that lock. The result is neither a reusable
// receipt nor permission to apply the plan.
func checkRetainedPairedBeforeApply(ctx context.Context, env Environment, in ApplyInput, record retainedPairedRecord, signed inventoryExport, review inventoryReview, fetch qualifiedPlanFetch) error {
	in, err := freezeInventoryApplyRequest(in)
	if err != nil {
		return err
	}
	return compareRetainedPairedRecord(ctx, env, in.Input, record, signed, review, fetch, &in)
}

func compareRetainedPairedRecord(ctx context.Context, env Environment, in Input, record retainedPairedRecord, signed inventoryExport, review inventoryReview, fetch qualifiedPlanFetch, request *ApplyInput) error {
	preApply := request != nil
	if !checkpointLive(ctx) || os.Geteuid() != 0 || in.ownJournal != "" || in.Decision == nil ||
		env.InventoryRequest != nil || env.InventoryRequestSHA256 != "" || (env.Lock == nil) == (env.heldData == nil) ||
		preApply && env.heldData == nil || record.pin == [32]byte{} || record.installPath == "" || record.recordPath == "" || record.installPath == record.recordPath ||
		!record.qualification.valid() || !hexDigest.MatchString(record.receipt) || len(record.decision) > MaxDecisionBytes ||
		record.original.PlanDigest != in.InstallPlan.Digest || record.original.PlanFile != in.InstallPlanFileSHA256 ||
		review.observe == nil || review.pairedRefresh == nil || review.pairedRefresh.preApply ||
		!inventoryKeyPresent(review.pairedRefresh.key) || fetch == nil {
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
		if err != nil || !inventoryKeyPresent(a.PublicKey) {
			return inventoryAuthority{}, errInventoryPreview
		}
		current = a
		current.PublicKey = bytes.Clone(a.PublicKey)
		return a, nil
	}
	blocked, err := buildReview(ctx, env, in, func(p *planner, h Host, rebuild func() bool) error {
		// Reject another requested plan before any authority observation.
		// Confirmation below independently reopens the same pinned record
		// and verifies its commitment against the fresh signed review.
		var held *inventoryInputFile
		if preApply {
			if request.Confirm != h.Hostname || !p.installationLockMatches(h) || p.ip.SmokeProfile == nil {
				return errInventoryPreview
			}
			profileBytes := p.profileBytes(serviceinstall.TeardownConfigRoot+"/smoke-profile.json", *p.ip.SmokeProfile)
			profile, err := inventorycodec.DecodeTeardownProfile(profileBytes, maxConfigFile)
			if err != nil || !inventoryOutputName(record.recordPath, h.DataDir, profile.Workspace) {
				return errInventoryPreview
			}
			held, err = pinInventoryInput(ctx, p.fs, record.recordPath, int64(maxPairedRecordBytes))
			if err != nil {
				return errInventoryPreview
			}
			defer held.close()
			raw, err := held.contents(ctx)
			if err != nil {
				return errInventoryPreview
			}
			candidate, err := pairedRecordCandidate(raw, record.pin)
			if err != nil || !bytes.Equal(raw[pairedRecordOffset:], request.PlanBytes) || !candidate.Applicable ||
				candidate.Host != h || candidate.CP.Use != UseLabDrill || candidate.CP.Verification != VerificationCPUnverified ||
				candidate.CP.DecisionSHA256 != in.DecisionSHA256 || !p.pairedInstallationMatches(candidate, record.original) || !held.matches(ctx) {
				return errInventoryPreview
			}
		}
		pins := pairedJournalPins{original: record.original, qualification: record.qualification, receipt: record.receipt, decision: record.decision}
		if _, err := p.reviewPairedJournalLocked(signed, review, pins, h, rebuild); err != nil {
			return errInventoryPreview
		}
		// Confirmation reopens both files and repeats the blocked build and
		// history walk on each side of the plan-specific challenge.
		final := refresh
		final.preApply = preApply
		if held != nil && !held.matches(ctx) ||
			p.confirmQualifiedPairedPlan(ctx, h, record.installPath, record.recordPath, record.pin, record.original, final, current, fetch) != nil ||
			held != nil && !held.matches(ctx) || !p.installationLockMatches(h) {
			return errInventoryPreview
		}
		return nil
	}, nil, preApply)
	if err != nil || blocked.Applicable || blocked.Digest == "" || !checkpointLive(ctx) {
		return errInventoryPreview
	}
	return nil
}

// These inputs are independent of the export. No caller-supplied owner
// list or previously saved plan participates in journal reconstruction.
type pairedJournalPins struct {
	original      teardownproof.Installation
	qualification inventoryQualification
	receipt       string
	decision      []byte
}

// Both initial and reopened journal-only reviews start with the original
// locked installation. Checkpoint ownership needs its separate evidence.
func (p *planner) reviewPairedJournalLocked(signed inventoryExport, review inventoryReview, pins pairedJournalPins, h Host, rebuild func() bool) (pairedInventoryReview, error) {
	if p == nil || p.pairedOutput == nil {
		return pairedInventoryReview{}, errInventoryPreview
	}
	p.pairedOutput.close()
	if !checkpointLive(p.ctx) || p.blockedDigest == "" || review.observe == nil || review.pairedRefresh == nil || rebuild == nil ||
		!pins.qualification.valid() || !hexDigest.MatchString(pins.receipt) || len(pins.decision) > MaxDecisionBytes {
		return pairedInventoryReview{}, errInventoryPreview
	}
	pins.decision = bytes.Clone(pins.decision)
	decision, err := DecodeDecision(pins.decision)
	if err != nil || decision.NodeID != pins.original.NodeID || FileSHA256(pins.decision) != p.cp.DecisionSHA256 {
		return pairedInventoryReview{}, errInventoryPreview
	}
	observe := review.observe
	review.observe = func(ctx context.Context) (inventoryAuthority, error) {
		a, err := observe(ctx)
		if err != nil || a.Qualification != pins.qualification {
			return inventoryAuthority{}, errInventoryPreview
		}
		return a, nil
	}
	// Identify the original installation before collecting its workspace
	// history or requesting any remote observations. Confirmation repeats
	// this comparison against the retained plan.
	installed := Plan{Host: h, Install: p.installation, CP: p.cp}
	if p.ip.SmokeProfile == nil || !p.pairedInstallationMatches(installed, pins.original) {
		return pairedInventoryReview{}, errInventoryPreview
	}
	raw := p.profileBytes(serviceinstall.TeardownConfigRoot+"/smoke-profile.json", *p.ip.SmokeProfile)
	profile, err := inventorycodec.DecodeTeardownProfile(raw, maxConfigFile)
	if err != nil {
		return pairedInventoryReview{}, errInventoryPreview
	}
	pin, err := p.pinPairedRoot(h, profile.Workspace)
	if err != nil {
		return pairedInventoryReview{}, errInventoryPreview
	}
	defer pin.close()
	owners, err := pin.journalEvidence(p.ctx, profile, p.cp.NodeID, pins.qualification, pins.receipt)
	if err != nil || len(owners) == 0 || !p.installationLockMatches(h) {
		return pairedInventoryReview{}, errInventoryPreview
	}
	local := inventoryObservation{
		NodeID: p.cp.NodeID, Hostname: h.Hostname, MachineIDHash: h.MachineIDHash, InstallPlanSHA256: p.ip.Digest,
		AcceptedGenerationSHA256: owners[0].GenerationSHA256, Decision: pins.decision, Owners: owners,
	}
	if !pairedDecisionMatches(p.cp, local) {
		return pairedInventoryReview{}, errInventoryPreview
	}
	result, err := p.reviewPairedInventoryLocked(signed, review, local, h, rebuild)
	if err != nil || !result.paired || !p.installationLockMatches(h) ||
		p.pairedOutput.root == nil || p.pairedOutput.acceptance.ReceiptSHA256 != pins.receipt ||
		p.pairedOutput.root.mount != pin.mount || p.pairedOutput.root.descriptor.SHA256() != pin.descriptor.SHA256() {
		p.pairedOutput.close()
		return pairedInventoryReview{}, errInventoryPreview
	}
	return result, nil
}
