package nodeteardown

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"os"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/teardownproof"
)

// Only the first locked comparison supplies these pins to independent
// custody. Confirmation cannot advance them or return an applicable plan.
type ordinaryAssignmentEvidence struct {
	plan       teardownproof.AssignmentPlan
	commitment [32]byte
}

type ordinaryAssignmentReview struct {
	installPath string
	original    teardownproof.Installation
	signed      inventoryExport
	review      inventoryReview
	local       inventoryObservation
	generation  hostruntime.HostGeneration
	receipt     string
}

func (r ordinaryAssignmentReview) preview(ctx context.Context, env Environment, in Input) (ordinaryAssignmentEvidence, error) {
	return r.compare(ctx, env, in, nil, nil)
}

// A second locked comparison opens the record itself. The caller supplies
// the digest from independent custody, never a pre-decoded plan.
type ordinaryAssignmentRecord struct {
	path  string
	pin   [32]byte
	fetch func(context.Context, [32]byte, teardownproof.AssignmentPlan) (teardownproof.Revalidation, []byte, error)
}

func (r ordinaryAssignmentReview) confirm(ctx context.Context, env Environment, in Input, record ordinaryAssignmentRecord) error {
	_, err := r.compare(ctx, env, in, &record, nil)
	return err
}

// checkBeforeApply only observes. The caller must retain its exclusive DATA
// lock and supply a fresh pre-apply responder for the reopened record.
func (r ordinaryAssignmentReview) checkBeforeApply(ctx context.Context, env Environment, in ApplyInput, record ordinaryAssignmentRecord) error {
	request, err := freezeInventoryApplyRequest(in)
	if err != nil {
		return err
	}
	_, err = r.compare(ctx, env, request.Input, &record, &request)
	return err
}

func (r ordinaryAssignmentReview) compare(ctx context.Context, env Environment, in Input, record *ordinaryAssignmentRecord, request *ApplyInput) (ordinaryAssignmentEvidence, error) {
	preApply := request != nil
	var zero, result ordinaryAssignmentEvidence
	if preApply && (record == nil || env.heldData == nil || env.Lock != nil) {
		return zero, errInventoryPreview
	}
	if record != nil && (record.fetch == nil || record.pin == [32]byte{} || record.path == "" || record.path == r.installPath) {
		return zero, errInventoryPreview
	}
	if os.Geteuid() != 0 || !checkpointLive(ctx) || r.review.witness == nil || r.review.revalidation == nil ||
		r.review.revalidation.bound != nil || r.review.pairedRefresh != nil || r.review.observe == nil {
		return zero, errInventoryPreview
	}
	refresh := *r.review.revalidation
	r.review.revalidation = &refresh
	inspect := func(p *planner, host Host, rebuild func() bool) error {
		// The locked planner hashes the canonical encoding. The reopened
		// record must independently match that same digest in matchesOriginal.
		if preApply && (request.Confirm != host.Hostname || request.PlanSHA256 != hex.EncodeToString(p.ordinaryPlan[:])) {
			return errInventoryPreview
		}
		file, err := pinInventoryInput(ctx, p.fs, r.installPath, maxConfigFile)
		if err != nil {
			return errInventoryPreview
		}
		defer file.close()
		raw, err := file.contents(ctx)
		if err != nil {
			return errInventoryPreview
		}
		// Reject a reinstall before contacting either authority. Repeat
		// around the one allowed rebuild and after the last checkpoint read.
		installation := installationObservation{NodeID: r.original.NodeID, Journal: p.installation, DataIdentity: r.original.DataIdentity}
		check := func(next func() bool) bool {
			got, ok := p.compareOriginalInstallation(raw, installation, host, next)
			return ok && got == r.original && file.matches(ctx)
		}
		var bound *assignmentPlanRefresh
		stable := func() bool { return file.matches(ctx) }
		if record != nil {
			// The workspace is a descendant of DATA for an ordinary review.
			if !inventoryOutputName(record.path, host.DataDir, host.DataDir) {
				return errInventoryPreview
			}
			held, err := pinInventoryInput(ctx, p.fs, record.path, int64(teardownproof.AssignmentRecordBytes))
			if err != nil {
				return errInventoryPreview
			}
			defer held.close()
			bound, stable, err = record.bind(p, host, file, held, &refresh, preApply)
			if err != nil {
				return errInventoryPreview
			}
		}
		if !check(stable) || bound != nil && !r.matchesOriginal(bound.plan, p.ordinaryPlan) {
			return errInventoryPreview
		}
		reviewed, err := p.reviewOrdinaryInventoryLocked(r.signed, r.review, r.local, host, r.generation, r.receipt, func() bool {
			return stable() && check(rebuild)
		})
		if err != nil || !check(stable) {
			return errInventoryPreview
		}
		result, err = reviewed.assignmentEvidence(p.ordinaryPlan, r.original)
		if err != nil || !stable() || bound != nil && (result.plan != bound.plan || result.commitment != bound.commitment) {
			return errInventoryPreview
		}
		return nil
	}
	var err error
	if preApply {
		_, err = buildForOrdinaryPreApply(ctx, env, in, inspect)
	} else {
		_, err = buildForReview(ctx, env, in, nil, inspect)
	}
	if err != nil || !checkpointLive(ctx) {
		return zero, errInventoryPreview
	}
	return result, nil
}

// Do not send a challenge for another local plan or installation.
func (r ordinaryAssignmentReview) matchesOriginal(b teardownproof.AssignmentPlan, plan [32]byte) bool {
	return b.Plan == plan && b.DataIdentity == r.original.DataIdentity &&
		hex.EncodeToString(b.PlanFile[:]) == r.original.PlanFile && hex.EncodeToString(b.Intent[:]) == r.original.Intent &&
		hex.EncodeToString(b.Complete[:]) == r.original.Complete
}

// The ordinary workspace is already attributed by the drain verifier.
// Bind the separate inventory walk without changing the planner's evidence.
func (r pairedInventoryReview) assignmentEvidence(plan [32]byte, original teardownproof.Installation) (ordinaryAssignmentEvidence, error) {
	if r.paired {
		return ordinaryAssignmentEvidence{}, errInventoryPreview
	}
	return r.bindAssignmentPlan(plan, original)
}

// Both assignment-backed paths retain all ten pins. The caller first
// checks the plan against the appropriate locked planner observation.
func (r pairedInventoryReview) bindAssignmentPlan(plan [32]byte, original teardownproof.Installation) (ordinaryAssignmentEvidence, error) {
	var zero ordinaryAssignmentEvidence
	e := r.assignmentAuthority
	if r.preview.Version != 2 || original.NodeID != e.NodeID || original.PlanDigest != e.InstallPlanSHA256 ||
		r.preview.NodeID != e.NodeID || r.preview.InstallPlanSHA256 != e.InstallPlanSHA256 ||
		r.preview.ExportSHA256 != e.ExportSHA256 || len(r.signed.Body) > 4<<20 || FileSHA256(r.signed.Body) != e.ExportSHA256 ||
		!ed25519.Verify(e.InventoryKey[:], r.signed.Body, r.signed.Signature) {
		return zero, errInventoryPreview
	}
	b := teardownproof.AssignmentPlan{Plan: plan, Signature: sha256.Sum256(r.signed.Signature), ResponseKey: r.responseKey, DataIdentity: original.DataIdentity}
	for dst, value := range map[*[32]byte]string{
		&b.PlanFile: original.PlanFile, &b.Intent: original.Intent, &b.Complete: original.Complete,
		&b.Request: r.requestSHA256, &b.Graph: r.graphSHA256, &b.Checkpoint: r.checkpointSHA256,
	} {
		if !hexDigest.MatchString(value) {
			return zero, errInventoryPreview
		}
		if _, err := hex.Decode(dst[:], []byte(value)); err != nil {
			return zero, errInventoryPreview
		}
	}
	pin, err := e.PlanCommitment(b)
	if err != nil || pin == [32]byte{} {
		return zero, errInventoryPreview
	}
	return ordinaryAssignmentEvidence{plan: b, commitment: pin}, nil
}

// Keep the record and installer descriptors pinned across every assignment
// challenge. Both ordinary and mixed histories use the same custody pins.
func (record ordinaryAssignmentRecord) bind(p *planner, host Host, file, held *inventoryInputFile, refresh *inventoryRevalidation, preApply bool) (*assignmentPlanRefresh, func() bool, error) {
	ctx := p.ctx
	data, err := held.contents(ctx)
	if err != nil {
		return nil, nil, errInventoryPreview
	}
	plan, err := refresh.expected.DecodeAssignmentRecord(data, record.pin)
	if err != nil {
		return nil, nil, errInventoryPreview
	}
	commitment, err := refresh.expected.PlanCommitment(plan)
	if err != nil {
		return nil, nil, errInventoryPreview
	}
	stable := func() bool {
		raw, err := held.contents(ctx)
		return err == nil && sha256.Sum256(raw) == record.pin && file.matches(ctx) && p.installationLockMatches(host)
	}
	bound := &assignmentPlanRefresh{plan: plan, commitment: commitment, preApply: preApply, fetch: func(step context.Context, nonce [32]byte, b teardownproof.AssignmentPlan) (teardownproof.Revalidation, []byte, error) {
		if !stable() {
			return teardownproof.Revalidation{}, nil, errInventoryPreview
		}
		observed, sig, err := record.fetch(step, nonce, b)
		if err != nil || !stable() {
			return teardownproof.Revalidation{}, nil, errInventoryPreview
		}
		return observed, sig, nil
	}}
	refresh.fetch, refresh.bound = nil, bound
	return bound, stable, nil
}
