package hostruntime

import (
	"context"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"path/filepath"
	"time"
)

// TransitionEvidenceRequest selects existing protected records. Environment
// preimages are deliberately not inputs. This is evidence, never action authority.
type TransitionEvidenceRequest struct {
	Version           int                        `json:"version"`
	NodeID            string                     `json:"node_id"`
	Manifest          checkpoint.Manifest        `json:"manifest"`
	PriorOwnership    checkpoint.Ownership       `json:"prior_ownership"`
	Policy            CheckpointTransitionPolicy `json:"policy"`
	SourceChallengeID string                     `json:"source_challenge_id"`
	TargetChallengeID string                     `json:"target_challenge_id"`
}

func (q TransitionEvidenceRequest) Valid() bool {
	return q.Version == 1 && q.NodeID != "" && q.NodeID == q.Manifest.Source.NodeID && q.Manifest.Valid() && q.PriorOwnership.ValidFor(q.Manifest) && q.PriorOwnership.Version == 2 && q.PriorOwnership.Phase == "resume_retryable" && q.PriorOwnership.Resume == nil && len(q.PriorOwnership.RetiredAttempts) > 0 && len(q.PriorOwnership.RetiredAttempts) < checkpoint.MaxRetiredResumeAttempts && q.Policy.Valid() && operationPattern.MatchString(q.SourceChallengeID) && operationPattern.MatchString(q.TargetChallengeID) && q.SourceChallengeID != q.TargetChallengeID
}
func (q TransitionEvidenceRequest) Matches(e CheckpointTransitionEvidence) bool {
	return q.Valid() && e.Valid() && e.NodeID == q.NodeID && e.CheckpointID == q.Manifest.CheckpointID && e.ManifestSHA256 == q.Manifest.SHA256() && e.ExpectedOwnershipSHA256 == checkpoint.OwnershipSHA256(q.PriorOwnership) && e.PolicySHA256 == q.Policy.SHA256() && e.SourceNodeGenerationSHA256 == q.Manifest.Source.NodeGenerationSHA256 && e.Source.Compatibility == q.Manifest.Compatibility && e.Target.Compatibility == q.Manifest.Compatibility && ValidateCheckpointTransitionDiff(q.Policy, e) == nil
}

// AssembleTransitionEvidence reads protected metadata and signed capture history.
// It does not verify payload availability, approve policy, fence a runtime or
// retain launch authority; preparation and execution repeat those independent gates.
// Historical acceptances require the configured issuer key to remain unchanged.
func (f *PersistentFleet) AssembleTransitionEvidence(ctx context.Context, q TransitionEvidenceRequest, public string, policy PolicyObserver) (CheckpointTransitionEvidence, error) {
	if policy == nil {
		return CheckpointTransitionEvidence{}, ErrInvalid
	}
	observe := func(ctx context.Context, p Profile) (HostGeneration, checkpoint.Compatibility, error) {
		g, err := policyGeneration(policy)(ctx, p)
		if err != nil {
			return g, checkpoint.Compatibility{}, err
		}
		c, err := CurrentCheckpointCompatibility(ctx, p)
		return g, c, err
	}
	return f.assembleTransitionEvidenceObserved(ctx, q, public, observe)
}
func (f *PersistentFleet) assembleTransitionEvidenceObserved(ctx context.Context, q TransitionEvidenceRequest, public string, observe qualificationProvenanceObserver) (CheckpointTransitionEvidence, error) {
	var zero CheckpointTransitionEvidence
	if !q.Valid() || public == "" || observe == nil || !q.Policy.ValidAt(time.Now().UTC()) {
		return zero, ErrInvalid
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed || f.qualification == nil {
		return zero, ErrRecoveryRequired
	}
	source, err := f.lookupQualificationProvenanceLocked(ctx, q.SourceChallengeID)
	if err != nil {
		return zero, err
	}
	target, err := f.lookupQualificationProvenanceLocked(ctx, q.TargetChallengeID)
	if err != nil {
		return zero, err
	}
	pins := &transitionProvenancePins{source: source, target: target}
	defer pins.Close()
	pins.root, err = pinQualificationWorkspace(f.p.Workspace)
	if err != nil {
		return zero, err
	}
	pins.lane, err = pinQualificationWorkspace(f.qualification.profile.Workspace)
	if err != nil {
		return zero, err
	}
	var found bool
	pins.sourceAcceptance, found, err = readQualificationAcceptance(pins.root, source, public)
	if err != nil || !found {
		return zero, ErrRecoveryRequired
	}
	pins.targetAcceptance, found, err = readQualificationAcceptance(pins.root, target, public)
	if err != nil || !found {
		return zero, ErrRecoveryRequired
	}
	if pins.sourceAcceptance.Acceptance.NodeID != q.NodeID || pins.targetAcceptance.Acceptance.NodeID != q.NodeID || pins.targetAcceptance.Acceptance.Epoch <= pins.sourceAcceptance.Acceptance.Epoch || source.CompletedAt.After(q.Manifest.CreatedAt) || pins.sourceAcceptance.Acceptance.AcceptedAt.After(q.Manifest.CreatedAt.Add(5*time.Second)) || !pins.root.matches(source.Root) || !pins.lane.matches(source.Lane) {
		return zero, ErrRecoveryRequired
	}
	// Only a capture in the manifest's source window may bind (retention
	// keeps exactly those; see qualification_provenance_retention.go).
	if err = requireQualificationSourceWindow(ctx, pins.root, q.Manifest, source); err != nil {
		return zero, err
	}
	a, err := source.EnvironmentForCompatibility(q.Manifest.Compatibility)
	if err != nil {
		return zero, err
	}
	b, err := target.EnvironmentForCompatibility(q.Manifest.Compatibility)
	if err != nil {
		return zero, err
	}
	e := CheckpointTransitionEvidence{Version: 1, NodeID: q.NodeID, CheckpointID: q.Manifest.CheckpointID, ManifestSHA256: q.Manifest.SHA256(), ExpectedOwnershipSHA256: checkpoint.OwnershipSHA256(q.PriorOwnership), SourceNodeGenerationSHA256: source.Lane.hash(), TargetNodeGenerationSHA256: target.Lane.hash(), PolicySHA256: q.Policy.SHA256(), Source: a, Target: b}
	if !q.Matches(e) {
		return zero, ErrRecoveryRequired
	}
	entries, err := f.entries()
	if err != nil {
		return zero, err
	}
	entry, ok := entries[q.Manifest.Source.StartOperationID]
	if !ok || entry.Owner != q.Manifest.Source.DiskOwnerOperationID || entry.CommandSHA256 != q.Manifest.Source.StartCommandSHA256 {
		return zero, ErrRecoveryRequired
	}
	workspace := filepath.Join(f.dir, entry.Owner)
	if m := f.managers[entry.Owner]; m != nil {
		workspace = m.p.Workspace
	}
	store, err := checkpoint.OpenReader(filepath.Join(workspace, "checkpoint-artifacts"))
	if err != nil {
		return zero, err
	}
	defer store.Close()
	check := func() error {
		m, o, err := store.ReadOwnershipMetadata(ctx, q.Manifest.CheckpointID, q.Manifest.SHA256())
		if err != nil {
			return err
		}
		if m.SHA256() != q.Manifest.SHA256() || checkpoint.OwnershipSHA256(o) != e.ExpectedOwnershipSHA256 {
			return ErrRecoveryRequired
		}
		return nil
	}
	if err = check(); err != nil {
		return zero, err
	}
	if err = pins.revalidate(ctx, f.p, f.qualification.profile, TransitionResumeCommand{Policy: q.Policy, Evidence: e}, observe); err != nil {
		return zero, err
	}
	if err = check(); err != nil {
		return zero, err
	}
	return e, ctx.Err()
}
