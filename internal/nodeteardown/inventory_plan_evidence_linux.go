package nodeteardown

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/shapehost/shapebox/internal/serviceinstall"
	"github.com/shapehost/shapebox/internal/teardownproof"
)

// Private comparison between two independently refreshed locked reviews.
// The canonical plan covers the journal, host, workspace identity, request
// and graph. The approval digest also binds the issuer's installation pins.
// Equality alone cannot prove freshness and never grants apply authority.
type pairedPlanEvidence struct {
	binding   teardownproof.PairedPlan
	authority teardownproof.PairedRevalidation
}

func (r pairedInventoryReview) planEvidence(candidate Plan, original teardownproof.Installation) (pairedPlanEvidence, error) {
	e := r.pairedAuthority
	j := candidate.Install
	if original.NodeID != e.NodeID || original.PlanDigest != j.PlanDigest || original.PlanFile != j.InstallPlanFileSHA256 ||
		original.Intent != j.IntentSHA256 || original.Complete != j.CompleteSHA256 || original.DataIdentity == [32]byte{} ||
		!r.paired || r.checkpointSHA256 != "" || r.responseKey == [32]byte{} || r.responseKey == e.InventoryKey ||
		e.NodeID != candidate.CP.NodeID || e.InstallPlanSHA256 != j.PlanDigest || j.Shape != ShapeComplete ||
		!hexDigest.MatchString(j.InstallPlanFileSHA256) || !hexDigest.MatchString(j.IntentSHA256) || !hexDigest.MatchString(j.CompleteSHA256) ||
		e.ExportSHA256 != r.preview.ExportSHA256 || len(r.signed.Body) > 4<<20 || FileSHA256(r.signed.Body) != e.ExportSHA256 ||
		!ed25519.Verify(e.InventoryKey[:], r.signed.Body, r.signed.Signature) || !r.matchesPlan(candidate) {
		return pairedPlanEvidence{}, errInventoryPreview
	}
	raw, err := Encode(candidate)
	if err != nil {
		return pairedPlanEvidence{}, errInventoryPreview
	}
	binding := teardownproof.PairedPlan{Plan: sha256.Sum256(raw), Signature: sha256.Sum256(r.signed.Signature), ResponseKey: r.responseKey, DataIdentity: original.DataIdentity}
	for dst, value := range map[*[32]byte]string{
		&binding.PlanFile: j.InstallPlanFileSHA256, &binding.Intent: j.IntentSHA256, &binding.Complete: j.CompleteSHA256, &binding.Request: r.requestSHA256, &binding.Graph: r.graphSHA256,
	} {
		if !hexDigest.MatchString(value) {
			return pairedPlanEvidence{}, errInventoryPreview
		}
		if _, err := hex.Decode(dst[:], []byte(value)); err != nil || *dst == [32]byte{} {
			return pairedPlanEvidence{}, errInventoryPreview
		}
	}
	return pairedPlanEvidence{binding: binding, authority: e}, nil
}

// The signed commitment binds a claimed installation. Independently
// reconstruct its original DATA tuple and completion journal while holding
// this installation's lock. Only the paired review may account for the
// inventory blockers. Ordinary teardown remains closed.
func (p *planner) pairedInstallationMatches(candidate Plan, original teardownproof.Installation) bool {
	j := candidate.Install
	if p == nil || p.shape != ShapeComplete || j.Shape != ShapeComplete || p.installation != j ||
		p.ip.Digest != j.PlanDigest || p.cp != candidate.CP || p.cp.Enrollment != EnrollmentEnrolled ||
		p.cp.Binding != BindingDecisionRecord || p.workload != WorkloadTeardownCompleted ||
		p.cp.NodeID == "" || p.cp.NodeID != original.NodeID || original.PlanDigest != j.PlanDigest ||
		original.PlanFile != j.InstallPlanFileSHA256 || original.Intent != j.IntentSHA256 || original.Complete != j.CompleteSHA256 ||
		!p.installationLockMatches(candidate.Host) {
		return false
	}
	digest, ok := originalDataDigest(p.ip, candidate.Host)
	if !ok || digest != original.DataIdentity {
		return false
	}
	scratch := planner{ip: p.ip, fs: p.fs, env: p.env, layout: p.layout, objects: map[string]Object{}}
	observed, err := scratch.readJournal()
	observed.InstallPlanFileSHA256 = j.InstallPlanFileSHA256
	return err == nil && observed == j && p.installationLockMatches(candidate.Host)
}

// Compare a new locked review with the retained candidate before asking
// for a plan-specific observation. Neither response grants apply authority.
func (p *planner) confirmPairedPlan(ctx context.Context, host Host, installPath, recordPath string, recordPin [32]byte, original teardownproof.Installation, refresh pairedInventoryRevalidation, current inventoryAuthority, fetch func(context.Context, [32]byte, teardownproof.PairedPlan) (teardownproof.PairedRevalidation, []byte, error)) error {
	if p == nil || p.pairedOutput == nil || p.pairedOutput.root == nil || ctx == nil || fetch == nil || ctx.Err() != nil || !p.installationLockMatches(host) {
		return errInventoryPreview
	}
	// Both paths and the independently retained record digest come from
	// the operator. Keep both original descriptors through the challenge.
	if recordPin == [32]byte{} || !inventoryOutputName(recordPath, host.DataDir, p.pairedOutput.review.workspace) {
		return errInventoryPreview
	}
	record, err := pinInventoryInput(ctx, p.fs, recordPath, int64(maxPairedRecordBytes))
	if err != nil {
		return errInventoryPreview
	}
	defer record.close()
	// Derive the candidate and binding from this descriptor. A prior
	// decode by the caller cannot stand in for the locked comparison.
	raw, err := record.contents(ctx)
	if err != nil {
		return errInventoryPreview
	}
	candidate, retained, err := p.reopenPairedRecord(raw, recordPin, original)
	if err != nil || candidate.Host != host || !record.matches(ctx) {
		return errInventoryPreview
	}
	reviewedFile := func() bool {
		raw, err := record.contents(ctx)
		return err == nil && sha256.Sum256(raw) == recordPin && matchesPairedRecord(raw, candidate, retained) && record.matches(ctx)
	}
	planFile, err := pinInventoryInput(ctx, p.fs, installPath, maxConfigFile)
	if err != nil {
		return errInventoryPreview
	}
	defer planFile.close()
	originalFile := p.originalInstallerCheck(ctx, planFile, original)
	scope, root := p.pairedOutput, p.pairedOutput.root
	matches := func() bool {
		if ctx.Err() != nil || !reviewedFile() || !originalFile() || p.pairedOutput != scope || scope.root != root || scope.review.blockedDigest != p.blockedDigest || !p.installationLockMatches(host) {
			return false
		}
		fresh, err := scope.review.planEvidence(candidate, original)
		if err != nil || fresh != retained || fresh.authority != refresh.expected || !inventoryKeyPresent(refresh.key) ||
			[32]byte(refresh.key) != fresh.binding.ResponseKey || !refresh.liveAt(ctx, time.Now()) {
			return false
		}
		// A stable root alone cannot establish that the fleet and terminal
		// receipts survived the authority round trip. Resolve the name again
		// after scanning through the original descriptor.
		live := func() bool {
			return p.pairedOutput == scope && scope.root == root && p.installationLockMatches(host) && refresh.liveAt(ctx, time.Now())
		}
		if scope.rebuild == nil || scope.repeat == nil || !root.terminalsUnchanged(ctx, scope.terminals) ||
			!live() || !scope.rebuild() || !live() || !scope.repeat() || !live() {
			return false
		}
		currentRoot, err := p.pinPairedRoot(host, scope.review.workspace)
		if err != nil {
			return false
		}
		defer currentRoot.close()
		return currentRoot.mount == root.mount && currentRoot.descriptor.SHA256() == root.descriptor.SHA256() &&
			originalFile() && p.pairedInstallationMatches(candidate, original) && reviewedFile() && planFile.matches(ctx) && live()
	}
	if !matches() {
		return errInventoryPreview
	}
	refresh.fetch = func(ctx context.Context, nonce [32]byte) (teardownproof.PairedRevalidation, []byte, error) {
		if !p.installationLockMatches(host) || !record.matches(ctx) || !planFile.matches(ctx) {
			return teardownproof.PairedRevalidation{}, nil, errInventoryPreview
		}
		return fetch(ctx, nonce, retained.binding)
	}
	if _, err := refresh.refreshBound(ctx, current, &retained.binding); err != nil || !matches() {
		return errInventoryPreview
	}
	return nil
}

func (p *planner) originalInstallerCheck(ctx context.Context, planFile *inventoryInputFile, original teardownproof.Installation) func() bool {
	canonical, err := json.MarshalIndent(p.ip, "", "  ")
	if err != nil {
		return func() bool { return false }
	}
	canonical = append(canonical, '\n')
	return func() bool {
		raw, err := planFile.contents(ctx)
		if err != nil || FileSHA256(raw) != original.PlanFile || !bytes.Equal(raw, canonical) {
			return false
		}
		parsed, err := serviceinstall.ParsePlan(raw)
		return err == nil && parsed.Digest == original.PlanDigest && planFile.matches(ctx)
	}
}
