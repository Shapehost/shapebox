package hostruntime

import "github.com/shapehost/shapebox/internal/checkpoint"

// Typed transition journals retain their own identity throughout validation.
// No receipt here alone releases compute, backing or artifact reservations.
func validateTransitionProjection(g checkpointProjection) error {

	for id, r := range g.transitionAmbiguousDisposed {
		terminal, ok := g.transitionAmbiguousResults[id]
		if !ok || r.Command.Retirement.SHA256() != terminal.SHA256() {
			return ErrRecoveryRequired
		}
		owner := g.transitionOwners[terminal.Command.Execution.Request.Command.Manifest.Source.SuspendOperationID]
		if owner.AmbiguousRetirement == nil || *owner.AmbiguousRetirement != terminal.StoreRetirement() {
			return ErrRecoveryRequired
		}
	}
	for id, a := range g.transitionAuthorizations {
		c, ok := g.transitionResumes[id]
		if !ok {
			// Authorization is persisted before route/claim/intent. Its presence
			// reserves debt but supplies no launch or terminal success.
			c = a.Execution.Request.Command
			source, exists := g.suspended[c.Manifest.Source.SuspendOperationID]
			if !exists || source.Manifest.SHA256() != c.ManifestSHA256 {
				return ErrRecoveryRequired
			}
			if owner, typed := g.transitionOwners[c.Manifest.Source.SuspendOperationID]; typed {
				if owner.Phase != "transition_claimed" || owner.Resume != c.ResumeIdentity() || owner.Transition != c.Proof || checkpoint.OwnershipSHA256(owner.PriorOwnership) != checkpoint.OwnershipSHA256(c.PriorOwnership) {
					return ErrRecoveryRequired
				}
			} else if checkpoint.OwnershipSHA256(g.owners[c.Manifest.Source.SuspendOperationID]) != checkpoint.OwnershipSHA256(c.PriorOwnership) {
				return ErrRecoveryRequired
			}
		} else if a.Execution.Request.Command.SHA256() != c.SHA256() {
			return ErrRecoveryRequired
		}
		if r, ok := g.transitionResumed[id]; ok && !r.ValidForExecution(a.Execution) {
			return ErrRecoveryRequired
		}
	}
	for id, c := range g.transitionAmbiguousIntents {
		a, ok := g.transitionAuthorizations[id]
		if !ok || a.Execution.SHA256() != c.Execution.SHA256() || a.GrantSHA256() != c.ExecutionGrantSHA256 || !a.Grant.Payload.ExpiresAt.Equal(c.ExecutionGrantExpiresAt) {
			return ErrRecoveryRequired
		}
		o := g.transitionOwners[c.Execution.Request.Command.Manifest.Source.SuspendOperationID]
		if o.ClaimSHA256() != c.ExpectedOwnership.ClaimSHA256() {
			return ErrRecoveryRequired
		}
		if r, ok := g.transitionAmbiguousResults[id]; ok {
			if !r.ValidFor(c) || (o.AmbiguousRetirement != nil && *o.AmbiguousRetirement != r.StoreRetirement()) {
				return ErrRecoveryRequired
			}
		}
	}
	for id := range g.transitionAmbiguousResults {
		if _, ok := g.transitionAmbiguousIntents[id]; !ok {
			return ErrRecoveryRequired
		}
	}
	for id, c := range g.transitionResumes {
		if _, exists := g.resumes[id]; exists {
			return ErrRecoveryRequired
		}
		o, ok := g.transitionOwners[c.Manifest.Source.SuspendOperationID]
		if !ok || o.Resume != c.ResumeIdentity() || o.Transition != c.Proof || checkpoint.OwnershipSHA256(o.PriorOwnership) != checkpoint.OwnershipSHA256(c.PriorOwnership) {
			return ErrRecoveryRequired
		}
		if proof, present := g.exited[id]; present {
			if o.ResumeExit == nil || proof != *o.ResumeExit {
				return ErrRecoveryRequired
			}
		}
		if r, ok := g.transitionResumed[id]; ok {
			if !r.ValidFor(c) {
				return ErrRecoveryRequired
			}
			if o.Runtime != nil && *o.Runtime != r.Runtime {
				return ErrRecoveryRequired
			}
			if o.ResumeExit != nil && o.ResumeExit.Runtime != r.Runtime {
				return ErrRecoveryRequired
			}
			if o.UnlaunchedRetirement != nil || o.AmbiguousRetirement != nil {
				return ErrRecoveryRequired
			}
		}
	}
	for id := range g.transitionResumed {
		if _, ok := g.transitionAuthorizations[id]; !ok {
			return ErrRecoveryRequired
		}
		if _, ok := g.transitionResumes[id]; !ok {
			return ErrRecoveryRequired
		}
	}
	for id, c := range g.transitionTerminals {
		resume, ok := g.transitionResumes[id]
		if !ok && c.RepairAuthorization != nil {
			a, recorded := g.transitionAuthorizations[id]
			if !recorded && !c.NoDelivery || recorded && snapshotHash(a) != snapshotHash(*c.RepairAuthorization) {
				return ErrRecoveryRequired
			}
			if _, result := g.transitionTerminated[id]; result {
				return ErrRecoveryRequired
			}
			if owner, claimed := g.transitionOwners[c.Resume.Manifest.Source.SuspendOperationID]; claimed {
				if !recorded {
					return ErrRecoveryRequired
				}
				if owner.SHA256() != c.ExpectedOwnership.SHA256() {
					return ErrRecoveryRequired
				}
			} else if checkpoint.OwnershipSHA256(g.owners[c.Resume.Manifest.Source.SuspendOperationID]) != checkpoint.OwnershipSHA256(c.Resume.PriorOwnership) {
				return ErrRecoveryRequired
			}
			continue
		}
		if !ok || resume.SHA256() != c.Resume.SHA256() {
			return ErrRecoveryRequired
		}
		o := g.transitionOwners[c.Resume.Manifest.Source.SuspendOperationID]
		if o.ClaimSHA256() != c.ExpectedOwnership.ClaimSHA256() {
			return ErrRecoveryRequired
		}
		if r, ok := g.transitionTerminated[id]; ok {
			if !r.ValidFor(c) {
				return ErrRecoveryRequired
			}
			if r.Exit != nil && o.ResumeExit != nil && *r.Exit != *o.ResumeExit {
				return ErrRecoveryRequired
			}
			if o.UnlaunchedRetirement != nil && *o.UnlaunchedRetirement != r.StoreRetirement() {
				return ErrRecoveryRequired
			}
		}
	}
	for id, result := range g.transitionDisposed {
		terminal, ok := g.transitionTerminated[id]
		if !ok || result.Command.Retirement.SHA256() != terminal.SHA256() {
			return ErrRecoveryRequired
		}
		owner := g.transitionOwners[terminal.Command.Resume.Manifest.Source.SuspendOperationID]
		if owner.UnlaunchedRetirement == nil || *owner.UnlaunchedRetirement != terminal.StoreRetirement() {
			return ErrRecoveryRequired
		}
	}
	for id := range g.transitionTerminated {
		if _, ok := g.transitionTerminals[id]; !ok {
			return ErrRecoveryRequired
		}
	}
	return nil
}

func transitionSuccessorJournalMatches(g checkpointProjection, c SuspendCommand) bool {
	r, ok := g.transitionResumed[c.Source.StartOperationID]
	if !ok || !r.ValidFor(r.Command) {
		return false
	}
	p, s := r.Command, c.Source
	o, ok := g.transitionOwners[p.Manifest.Source.SuspendOperationID]
	if !ok || o.Resume != p.ResumeIdentity() || o.Runtime == nil || *o.Runtime != r.Runtime || o.Transition != p.Proof || s.StartCommandSHA256 != p.SHA256() || s.Generation != p.Identity.MachineGeneration || s.AssignmentID != p.Identity.AssignmentID || s.AssignmentEpoch != p.Identity.AssignmentEpoch || s.NodeGenerationSHA256 != p.Identity.NodeGenerationSHA256 || c.Compatibility != p.CurrentCompatibility || c.Resources != p.Manifest.Resources {
		return false
	}
	a := p.Manifest.Source
	if s.MachineID != a.MachineID || s.ProjectID != a.ProjectID || s.NodeID != a.NodeID || s.DiskOwnerOperationID != a.DiskOwnerOperationID || s.ProfileSHA256 != a.ProfileSHA256 || s.RuntimeProfileSHA256 != a.RuntimeProfileSHA256 || s.GuestBootID != a.GuestBootID || s.NetworkMode != a.NetworkMode || s.ArtifactPolicyID != p.TargetArtifactPolicyID || s.KernelSHA256 != a.KernelSHA256 || s.RootFSSHA256 != a.RootFSSHA256 || s.DataDiskSHA256 != a.DataDiskSHA256 || s.InitrdSHA256 != a.InitrdSHA256 || s.FirecrackerSHA256 != a.FirecrackerSHA256 || s.JailerSHA256 != a.JailerSHA256 {
		return false
	}
	if successor, complete := g.suspended[s.SuspendOperationID]; complete {
		return o.ResumeExit != nil && successor.SourceExit == *o.ResumeExit && successor.SourceExit.Runtime == r.Runtime && !successor.SourceExit.ExitedAt.Before(r.CompletedAt)
	}
	return o.Phase == "transition_running" || o.Phase == "transition_exited"
}
