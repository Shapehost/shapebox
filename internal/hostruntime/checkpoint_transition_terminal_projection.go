package hostruntime

import "github.com/ccycv/agents-cloud/internal/checkpoint"

// Typed transition journals retain their own identity throughout validation.
// No receipt here alone releases compute, backing or artifact reservations.
func validateTransitionProjection(g checkpointProjection) error {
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
			if o.UnlaunchedRetirement != nil {
				return ErrRecoveryRequired
			}
		}
	}
	for id := range g.transitionResumed {
		if _, ok := g.transitionResumes[id]; !ok {
			return ErrRecoveryRequired
		}
	}
	for id, c := range g.transitionTerminals {
		resume, ok := g.transitionResumes[id]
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
	for id := range g.transitionTerminated {
		if _, ok := g.transitionTerminals[id]; !ok {
			return ErrRecoveryRequired
		}
	}
	return nil
}
