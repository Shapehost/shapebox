package nodeteardown

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"slices"
	"time"

	"github.com/shapehost/shapebox/internal/inventorycodec"
	"github.com/shapehost/shapebox/internal/serviceinstall"
	"github.com/shapehost/shapebox/internal/teardownproof"
	"golang.org/x/sys/unix"
)

// One installation may have both journal-backed and ordinary owners.
// Compare the whole history under the caller's DATA lock. Neither a plan
// nor authorization to mutate the installation leaves this comparison.
func (m mixedApplyReview) checkBeforeApply(ctx context.Context, env Environment, in ApplyInput) error {
	r, record := m.review, m.record
	if !checkpointLive(ctx) || os.Geteuid() != 0 || env.Root != "/" || env.RootUID != 0 ||
		env.heldData == nil || env.Lock != nil || env.Drain == nil || in.Decision == nil ||
		env.InventoryRequest != nil || env.InventoryRequestSHA256 != "" ||
		record.fetch == nil || record.pin == [32]byte{} || record.path == "" || r.installPath == "" || record.path == r.installPath ||
		r.review.observe == nil || r.review.pairedRefresh != nil || r.review.witness == nil || r.review.revalidation == nil ||
		r.review.revalidation.bound != nil || !inventoryKeyPresent(r.review.revalidation.key) || !inventoryKeyPresent(r.review.witness.key) ||
		len(r.local.Owners) == 0 || len(r.local.Owners) > 1024 || len(r.local.Decision) > MaxDecisionBytes ||
		len(r.signed.Body) > 4<<20 || len(r.signed.Signature) != ed25519.SignatureSize ||
		!r.generation.ValidQualificationGeneration() || r.generation.SHA256() != r.local.AcceptedGenerationSHA256 {
		return errInventoryPreview
	}
	request, err := freezeInventoryApplyRequest(in)
	if err != nil {
		return errInventoryPreview
	}
	decision, ok := completedInventoryDecision(r.local.Decision)
	if !ok || decision != *request.Decision || decision.NodeID != r.original.NodeID {
		return errInventoryPreview
	}
	request.Decision = &decision
	candidate, err := Decode(request.PlanBytes)
	if err != nil || !candidate.Applicable || candidate.Host.Hostname != request.Confirm ||
		!pairedDecisionMatches(candidate.CP, r.local) || candidate.CP.DecisionSHA256 != request.DecisionSHA256 ||
		r.original.PlanDigest != request.InstallPlan.Digest || r.original.PlanFile != request.InstallPlanFileSHA256 {
		return errInventoryPreview
	}
	refresh, witness := *r.review.revalidation, *r.review.witness
	if !hexDigest.MatchString(r.receipt) || refresh.expected.QualificationReceiptSHA256 != r.receipt ||
		refresh.expected.GenerationSHA256 != r.local.AcceptedGenerationSHA256 {
		return errInventoryPreview
	}
	refresh.key, witness.key = bytes.Clone(refresh.key), bytes.Clone(witness.key)
	r.review.revalidation, r.review.witness = &refresh, &witness
	r.local.Decision, r.local.Owners = bytes.Clone(r.local.Decision), slices.Clone(r.local.Owners)
	r.signed.Body, r.signed.Signature = bytes.Clone(r.signed.Body), bytes.Clone(r.signed.Signature)

	inspect := func(p *planner, host Host, rebuild func() bool) error {
		if candidate.Host != host || p.pairedOutput == nil || p.blockedDigest == "" || p.ip.SmokeProfile == nil ||
			p.ip.Config.Runtime == nil || !p.pairedInstallationMatches(candidate, r.original) {
			return errInventoryPreview
		}
		raw := p.profileBytes(serviceinstall.TeardownConfigRoot+"/smoke-profile.json", *p.ip.SmokeProfile)
		profile, err := inventorycodec.DecodeTeardownProfile(raw, maxConfigFile)
		if err != nil || !inventoryOutputName(record.path, host.DataDir, profile.Workspace) {
			return errInventoryPreview
		}
		pin, err := p.pinPairedRoot(host, profile.Workspace)
		if err != nil {
			return errInventoryPreview
		}
		defer pin.close()
		file, err := pinInventoryInput(ctx, p.fs, r.installPath, maxConfigFile)
		if err != nil {
			return errInventoryPreview
		}
		defer file.close()
		originalFile := p.originalInstallerCheck(ctx, file, r.original)
		held, err := pinInventoryInput(ctx, p.fs, record.path, int64(teardownproof.AssignmentRecordBytes))
		if err != nil {
			return errInventoryPreview
		}
		defer held.close()
		bound, stable, err := record.bind(p, host, file, held, &refresh, true)
		if err != nil || !r.matchesOriginal(bound.plan, sha256.Sum256(request.PlanBytes)) {
			return errInventoryPreview
		}
		// Check the retained request and graph against the actual blocked
		// planner result before issuing any challenge. All walks below must
		// independently reproduce both digests.
		var st unix.Stat_t
		if unix.Fstat(pin.children[len(pin.children)-1], &st) != nil || st.Nlink == 0 {
			return errInventoryPreview
		}
		binding := inventoryPlanBinding{
			requestSHA256: hex.EncodeToString(bound.plan.Request[:]), graphSHA256: hex.EncodeToString(bound.plan.Graph[:]),
			blockedDigest: p.blockedDigest, blockers: p.unattributed, workspace: profile.Workspace, identity: *identityOf(st),
		}
		current := func() bool {
			return stable() && originalFile() && p.pairedInstallationMatches(candidate, r.original) && checkpointLive(ctx)
		}
		if !binding.matchesPlan(candidate) || !current() {
			return errInventoryPreview
		}
		recheck := func() bool { return current() && rebuild() && current() }
		reviewed, err := p.reviewPairedInventoryLocked(r.signed, r.review, r.local, host, recheck)
		scope := p.pairedOutput
		if err != nil || scope.root == nil || scope.repeat == nil || scope.acceptance.ReceiptSHA256 != r.receipt ||
			scope.root.mount != pin.mount || scope.root.descriptor.SHA256() != pin.descriptor.SHA256() {
			return errInventoryPreview
		}
		evidence, err := reviewed.mixedAssignmentEvidence(candidate, r.original)
		if err != nil || evidence.plan != bound.plan || evidence.commitment != bound.commitment ||
			!recheck() || !scope.repeat() || !current() {
			return errInventoryPreview
		}
		return nil
	}
	blocked, err := buildReview(ctx, env, request.Input, inspect, nil, true)
	now := time.Now().Unix()
	if err != nil || blocked.Applicable || blocked.Digest == "" || !checkpointLive(ctx) ||
		now < refresh.expected.IssuedAt || now >= refresh.expected.ExpiresAt {
		return errInventoryPreview
	}
	return nil
}
