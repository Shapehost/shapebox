package checkpoint

import (
	"context"
	"time"
)

// TransitionAmbiguousRetirement records containment of a prepared attempt whose
// child launch was not durably observed. It deliberately makes no never-launched
// or process-exit claim. The privileged executor verifies the bound observations;
// the store verifies identity, order, and separate physical-disposal references.
type TransitionAmbiguousRetirement struct {
	Version          int       `json:"version"`
	ClaimSHA256      string    `json:"claim_sha256"`
	ExecutionSHA256  string    `json:"execution_sha256"`
	PreparedSHA256   string    `json:"prepared_sha256"`
	AbsenceSHA256    string    `json:"absence_sha256"`
	ReceiptSHA256    string    `json:"receipt_sha256"`
	QuarantineSHA256 string    `json:"quarantine_sha256"`
	RetainedDiskMiB  int64     `json:"retained_disk_mib"`
	RetiredAt        time.Time `json:"retired_at"`
}

func (r TransitionAmbiguousRetirement) SHA256() string {
	return transitionHash("agents-cloud/checkpoint-transition-ambiguous-retirement/v1", r)
}
func (r TransitionAmbiguousRetirement) validFor(m Manifest, o TransitionOwnership) bool {
	_, offset := r.RetiredAt.Zone()
	if r.Version != 1 || r.ClaimSHA256 != o.ClaimSHA256() || r.RetainedDiskMiB < 0 || r.RetainedDiskMiB > 1<<40 || r.RetiredAt.IsZero() || offset != 0 || r.RetiredAt.Before(m.CreatedAt) || r.RetiredAt.Before(o.PriorOwnership.SourceExit.ExitedAt) || r.RetiredAt.Before(o.PriorOwnership.RetiredAttempts[len(o.PriorOwnership.RetiredAttempts)-1].RetiredAt) {
		return false
	}
	for _, hash := range []string{r.ExecutionSHA256, r.PreparedSHA256, r.AbsenceSHA256, r.ReceiptSHA256, r.QuarantineSHA256} {
		if !ownerDigest.MatchString(hash) {
			return false
		}
	}
	return true
}
func (s *Store) RecordTransitionAmbiguousRetirement(ctx context.Context, id, pin string, identity ResumeIdentity, proof TransitionAmbiguousRetirement) (TransitionOwnership, error) {
	proof.RetiredAt = proof.RetiredAt.UTC()
	return s.updateTransition(ctx, id, pin, identity, func(m Manifest, o *TransitionOwnership) (bool, error) {
		if !proof.validFor(m, *o) {
			return false, ErrConflict
		}
		if o.AmbiguousRetirement != nil {
			if *o.AmbiguousRetirement != proof {
				return false, ErrConflict
			}
			return false, nil
		}
		if o.Phase != "transition_claimed" || o.Runtime != nil || o.ResumeExit != nil || o.UnlaunchedRetirement != nil {
			return false, ErrRecoveryRequired
		}
		o.AmbiguousRetirement = &proof
		o.Phase = "transition_ambiguous_quarantined"
		o.Revision++
		return true, nil
	})
}
