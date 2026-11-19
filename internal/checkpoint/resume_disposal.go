package checkpoint

import (
	"context"
	"time"
)

// ResumeRetirementDisposalReference binds an executor's exact completed disposal.
// The store validates chain integrity, not filesystem cleanup or signatures. Its
// privileged caller must verify the complete typed receipt before passing a ref.
type ResumeRetirementDisposalReference struct {
	Version          int       `json:"version"`
	OperationID      string    `json:"operation_id"`
	RetirementSHA256 string    `json:"retirement_sha256"`
	ReceiptSHA256    string    `json:"receipt_sha256"`
	DisposedAt       time.Time `json:"disposed_at"`
}

func (r ResumeRetirementDisposalReference) Valid() bool {
	_, offset := r.DisposedAt.Zone()
	return r.Version == 1 && ownerID.MatchString(r.OperationID) && ownerDigest.MatchString(r.RetirementSHA256) && ownerDigest.MatchString(r.ReceiptSHA256) && !r.DisposedAt.IsZero() && offset == 0
}
func ResumeDisposalsValidFor(m Manifest, o Ownership, refs []ResumeRetirementDisposalReference) bool {
	if !o.ValidFor(m) || o.Version != 2 || len(o.RetiredAttempts) == 0 || len(refs) != len(o.RetiredAttempts) {
		return false
	}
	seen := map[string]bool{}
	for i, r := range refs {
		_, offset := r.DisposedAt.Zone()
		if r.Version != 1 || !ownerID.MatchString(r.OperationID) || seen[r.OperationID] || !ownerDigest.MatchString(r.ReceiptSHA256) || r.RetirementSHA256 != o.RetiredAttempts[i].SHA256() || r.DisposedAt.IsZero() || offset != 0 || r.DisposedAt.Before(o.RetiredAttempts[i].RetiredAt) {
			return false
		}
		if r.OperationID == m.Source.StartOperationID || r.OperationID == m.Source.SuspendOperationID || r.OperationID == m.Source.DiskOwnerOperationID {
			return false
		}
		for _, retired := range o.RetiredAttempts {
			if r.OperationID == retired.Resume.OperationID {
				return false
			}
		}
		if o.Resume != nil && r.OperationID == o.Resume.OperationID {
			return false
		}
		seen[r.OperationID] = true
	}
	return true
}
func sameResumeDisposals(a, b []ResumeRetirementDisposalReference) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// RetireAfterResumeDisposals explicitly permits final collection after all
// retained attempts have exact disposal proofs. A never-retried checkpoint needs
// only its authentic source exit; no resume exit is fabricated.
func (s *Store) RetireAfterResumeDisposals(ctx context.Context, id, pin string, refs []ResumeRetirementDisposalReference) (Ownership, error) {
	var out Ownership
	err := s.withLocked(ctx, func(fd int) error {
		m, e := verifyLocked(ctx, fd, id, pin)
		if e != nil {
			return e
		}
		o, ok, e := readOwnership(fd, m)
		if e != nil {
			return e
		}
		if !ok || !ResumeDisposalsValidFor(m, o, refs) {
			return ErrRecoveryRequired
		}
		if o.Phase == "retired" {
			if e = replayBarrier(fd); e != nil {
				return e
			}
			out = o
			return nil
		}
		if o.Phase != "resume_retryable" && o.Phase != "resume_exited" {
			return ErrBusy
		}
		o.Phase = "retired"
		o.Revision++
		if !o.ValidFor(m) {
			return ErrRecoveryRequired
		}
		if e = writeOwnership(fd, m, o); e != nil {
			return e
		}
		out = o
		return nil
	})
	return out, err
}
func (s *Store) CollectAfterResumeDisposals(ctx context.Context, id, pin string, refs []ResumeRetirementDisposalReference) (CollectionReceipt, error) {
	if len(refs) == 0 || len(refs) > MaxRetiredResumeAttempts {
		return CollectionReceipt{}, ErrInvalid
	}
	return s.collectWithIntegrityAndDisposals(ctx, id, pin, nil, refs, nil)
}
func collectionVersionValid(version int, m Manifest, o Ownership, refs []ResumeRetirementDisposalReference) bool {
	if version == 1 {
		return o.Version == 1 && len(refs) == 0
	}
	return version == 2 && ResumeDisposalsValidFor(m, o, refs)
}
