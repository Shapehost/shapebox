package checkpoint

import (
	"context"
	"golang.org/x/sys/unix"
	"time"
)

// TransitionResumeRetirement references a privileged executor's exact proof that
// this transitioned attempt never launched and its partial copy is quarantined.
// The store checks identity/order, not liveness, signatures or physical disposal.
type TransitionResumeRetirement struct {
	Version          int       `json:"version"`
	ClaimSHA256      string    `json:"claim_sha256"`
	ReceiptSHA256    string    `json:"receipt_sha256"`
	QuarantineSHA256 string    `json:"quarantine_sha256"`
	RetainedDiskMiB  int64     `json:"retained_disk_mib"`
	RetiredAt        time.Time `json:"retired_at"`
}

func (r TransitionResumeRetirement) SHA256() string {
	return transitionHash("agents-cloud/checkpoint-transition-retirement/v1", r)
}

// ClaimSHA256 identifies the immutable initial v3 claim, not a new executable
// command. No source generation, prior ownership or transition field is changed.
func (o TransitionOwnership) ClaimSHA256() string {
	o.Revision = o.PriorOwnership.Revision + 1
	o.Phase = "transition_claimed"
	o.Runtime = nil
	o.ResumeExit = nil
	o.UnlaunchedRetirement = nil
	o.AmbiguousRetirement = nil
	o.PriorDisposals = nil
	o.TransitionDisposal = nil
	return o.SHA256()
}
func (r TransitionResumeRetirement) validFor(m Manifest, o TransitionOwnership) bool {
	_, offset := r.RetiredAt.Zone()
	return r.Version == 1 && r.ClaimSHA256 == o.ClaimSHA256() && ownerDigest.MatchString(r.ReceiptSHA256) && ownerDigest.MatchString(r.QuarantineSHA256) && r.RetainedDiskMiB >= 0 && r.RetainedDiskMiB <= 1<<40 && !r.RetiredAt.IsZero() && offset == 0 && !r.RetiredAt.Before(o.PriorOwnership.SourceExit.ExitedAt) && !r.RetiredAt.Before(o.PriorOwnership.RetiredAttempts[len(o.PriorOwnership.RetiredAttempts)-1].RetiredAt) && !r.RetiredAt.Before(m.CreatedAt)
}
func (o TransitionOwnership) validTransitionLifecycle(m Manifest) bool {
	if o.Version != 3 || o.CheckpointID != m.CheckpointID || o.ManifestSHA256 != m.SHA256() || !o.Transition.ValidFor(m, o.PriorOwnership, o.Resume) {
		return false
	}
	base := o.PriorOwnership.Revision + 1
	phase := o.Phase
	if phase == "transition_retired" {
		if !transitionDisposalsValid(m, o, o.PriorDisposals, o.TransitionDisposal) {
			return false
		}
		if o.AmbiguousRetirement != nil {
			phase = "transition_ambiguous_quarantined"
		} else if o.UnlaunchedRetirement != nil {
			phase = "transition_quarantined"
		} else {
			phase = "transition_exited"
		}
		base++
	} else if len(o.PriorDisposals) != 0 || o.TransitionDisposal != nil {
		return false
	}
	if o.Runtime != nil && !runtimeValid(*o.Runtime, m, o.Resume.OperationID, o.Resume.CommandSHA256) {
		return false
	}
	switch phase {
	case "transition_claimed":
		return o.Revision == base && o.Runtime == nil && o.ResumeExit == nil && o.UnlaunchedRetirement == nil && o.AmbiguousRetirement == nil
	case "transition_running":
		return o.Revision == base+1 && o.Runtime != nil && o.ResumeExit == nil && o.UnlaunchedRetirement == nil && o.AmbiguousRetirement == nil
	case "transition_exited":
		if o.AmbiguousRetirement != nil || o.UnlaunchedRetirement != nil || !exitValid(o.ResumeExit, m, o.Resume.OperationID, o.Resume.CommandSHA256) || (o.ResumeExit.ExitedAt.Before(o.PriorOwnership.SourceExit.ExitedAt) || o.ResumeExit.ExitedAt.Before(o.PriorOwnership.RetiredAttempts[len(o.PriorOwnership.RetiredAttempts)-1].RetiredAt)) {
			return false
		}
		if o.Runtime != nil {
			if *o.Runtime != o.ResumeExit.Runtime {
				return false
			}
			base++
		}
		return o.Revision == base+1
	case "transition_quarantined":
		return o.Revision == base+1 && o.Runtime == nil && o.ResumeExit == nil && o.AmbiguousRetirement == nil && o.UnlaunchedRetirement != nil && o.UnlaunchedRetirement.validFor(m, o)
	case "transition_ambiguous_quarantined":
		return o.Revision == base+1 && o.Runtime == nil && o.ResumeExit == nil && o.UnlaunchedRetirement == nil && o.AmbiguousRetirement != nil && o.AmbiguousRetirement.validFor(m, o)
	}
	return false
}
func transitionDisposalsValid(m Manifest, o TransitionOwnership, prior []ResumeRetirementDisposalReference, current *ResumeRetirementDisposalReference) bool {
	if !ResumeDisposalsValidFor(m, o.PriorOwnership, prior) {
		return false
	}
	for _, r := range prior {
		if r.OperationID == o.Resume.OperationID || r.OperationID == o.Transition.TransitionID {
			return false
		}
	}
	var hash string
	var retiredAt time.Time
	if o.AmbiguousRetirement != nil {
		hash = o.AmbiguousRetirement.SHA256()
		retiredAt = o.AmbiguousRetirement.RetiredAt
	} else if o.UnlaunchedRetirement != nil {
		hash = o.UnlaunchedRetirement.SHA256()
		retiredAt = o.UnlaunchedRetirement.RetiredAt
	} else {
		return current == nil && o.ResumeExit != nil
	}
	if current == nil || !current.Valid() || current.RetirementSHA256 != hash || current.DisposedAt.Before(retiredAt) {
		return false
	}
	if current.OperationID == o.Resume.OperationID || current.OperationID == o.Transition.TransitionID || current.OperationID == m.Source.StartOperationID || current.OperationID == m.Source.SuspendOperationID || current.OperationID == m.Source.DiskOwnerOperationID {
		return false
	}
	for _, r := range prior {
		if r.OperationID == current.OperationID {
			return false
		}
	}
	for _, r := range o.PriorOwnership.RetiredAttempts {
		if r.Resume.OperationID == current.OperationID {
			return false
		}
	}
	return true
}
func sameTransitionDisposal(a, b *ResumeRetirementDisposalReference) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}
func (s *Store) updateTransition(ctx context.Context, id, pin string, identity ResumeIdentity, update func(Manifest, *TransitionOwnership) (bool, error)) (TransitionOwnership, error) {
	var out TransitionOwnership
	err := s.withLocked(ctx, func(fd int) error {
		m, e := verifyLocked(ctx, fd, id, pin)
		if e != nil {
			return e
		}
		o, found, e := readTransitionOwner(fd, m)
		if e != nil {
			return e
		}
		if !found || o.Resume != identity {
			return ErrConflict
		}
		changed, e := update(m, &o)
		if e != nil {
			return e
		}
		if !o.ValidFor(m) {
			return ErrRecoveryRequired
		}
		if e = ctx.Err(); e != nil {
			return e
		}
		if changed {
			if e = writeTransitionOwner(fd, m, o, nil); e != nil {
				return e
			}
		} else if e = unix.Fsync(fd); e != nil {
			return e
		}
		out = o
		return nil
	})
	return out, err
}
func (s *Store) RecordTransitionRunning(ctx context.Context, id, pin string, identity ResumeIdentity, runtime RuntimeIdentity) (TransitionOwnership, error) {
	return s.updateTransition(ctx, id, pin, identity, func(m Manifest, o *TransitionOwnership) (bool, error) {
		if !runtimeValid(runtime, m, identity.OperationID, identity.CommandSHA256) {
			return false, ErrConflict
		}
		if o.Runtime != nil {
			if *o.Runtime != runtime {
				return false, ErrConflict
			}
			return false, nil
		}
		if o.Phase != "transition_claimed" {
			return false, ErrRecoveryRequired
		}
		o.Runtime = &runtime
		o.Phase = "transition_running"
		o.Revision++
		return true, nil
	})
}
func (s *Store) RecordTransitionExit(ctx context.Context, id, pin string, identity ResumeIdentity, proof ExitProof) (TransitionOwnership, error) {
	proof.ExitedAt = proof.ExitedAt.UTC()
	return s.updateTransition(ctx, id, pin, identity, func(m Manifest, o *TransitionOwnership) (bool, error) {
		if !exitValid(&proof, m, identity.OperationID, identity.CommandSHA256) || (proof.ExitedAt.Before(o.PriorOwnership.SourceExit.ExitedAt) || proof.ExitedAt.Before(o.PriorOwnership.RetiredAttempts[len(o.PriorOwnership.RetiredAttempts)-1].RetiredAt)) {
			return false, ErrConflict
		}
		if o.ResumeExit != nil {
			if *o.ResumeExit != proof {
				return false, ErrConflict
			}
			return false, nil
		}
		if o.Phase != "transition_claimed" && o.Phase != "transition_running" {
			return false, ErrRecoveryRequired
		}
		if o.Runtime != nil && *o.Runtime != proof.Runtime {
			return false, ErrConflict
		}
		o.ResumeExit = &proof
		o.Phase = "transition_exited"
		o.Revision++
		return true, nil
	})
}
func (s *Store) RecordTransitionUnlaunchedRetirement(ctx context.Context, id, pin string, identity ResumeIdentity, proof TransitionResumeRetirement) (TransitionOwnership, error) {
	proof.RetiredAt = proof.RetiredAt.UTC()
	return s.updateTransition(ctx, id, pin, identity, func(m Manifest, o *TransitionOwnership) (bool, error) {
		if !proof.validFor(m, *o) {
			return false, ErrConflict
		}
		if o.UnlaunchedRetirement != nil {
			if *o.UnlaunchedRetirement != proof {
				return false, ErrConflict
			}
			return false, nil
		}
		if o.Phase != "transition_claimed" || o.Runtime != nil || o.ResumeExit != nil {
			return false, ErrRecoveryRequired
		}
		o.UnlaunchedRetirement = &proof
		o.Phase = "transition_quarantined"
		o.Revision++
		return true, nil
	})
}

// RetireTransition checks complete typed cleanup references. Physical quarantine
// disposal must already have been verified by the privileged caller. A running
// attempt requires its real exit; a never-launched attempt never invents one.
func (s *Store) RetireTransition(ctx context.Context, id, pin string, identity ResumeIdentity, prior []ResumeRetirementDisposalReference, current *ResumeRetirementDisposalReference) (TransitionOwnership, error) {
	return s.updateTransition(ctx, id, pin, identity, func(m Manifest, o *TransitionOwnership) (bool, error) {
		if !transitionDisposalsValid(m, *o, prior, current) {
			return false, ErrConflict
		}
		if o.Phase == "transition_retired" {
			if !sameResumeDisposals(o.PriorDisposals, prior) || !sameTransitionDisposal(o.TransitionDisposal, current) {
				return false, ErrConflict
			}
			return false, nil
		}
		if o.Phase != "transition_exited" && o.Phase != "transition_quarantined" && o.Phase != "transition_ambiguous_quarantined" {
			return false, ErrBusy
		}
		o.PriorDisposals = append([]ResumeRetirementDisposalReference(nil), prior...)
		if current != nil {
			v := *current
			o.TransitionDisposal = &v
		}
		o.Phase = "transition_retired"
		o.Revision++
		return true, nil
	})
}
