package checkpoint

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"
)

// Version 2 is opt-in only after an exact never-launched retirement. Version 1
// retains its original canonical bytes, single-claim rules and size limit.
const MaxRetiredResumeAttempts = 16
const ownershipMaxBytes = 32768

// UnlaunchedResumeRetirement references separately authenticated executor proof.
// It is not an ExitProof: no process identity is invented for an absent launch.
// ReceiptSHA256 binds the full signed-command/result history. QuarantineSHA256
// and RetainedDiskMiB keep preserved partial copies visible to accounting.
// This store checks ordering and integrity; its caller must verify authority,
// no-launch provenance, durable quarantine and the full receipt before writing.
type UnlaunchedResumeRetirement struct {
	Version          int            `json:"version"`
	Resume           ResumeIdentity `json:"resume"`
	ManifestSHA256   string         `json:"manifest_sha256"`
	ReceiptSHA256    string         `json:"receipt_sha256"`
	QuarantineSHA256 string         `json:"quarantine_sha256"`
	RetainedDiskMiB  int64          `json:"retained_disk_mib"`
	RetiredAt        time.Time      `json:"retired_at"`
}

func (r UnlaunchedResumeRetirement) SHA256() string {
	b, e := json.Marshal(r)
	if e != nil {
		return ""
	}
	h := sha256.Sum256(append([]byte("agents-cloud/unlaunched-resume-retirement/v1\x00"), b...))
	return hex.EncodeToString(h[:])
}

func resumeValidAfterRetirements(r ResumeIdentity, m Manifest, history []UnlaunchedResumeRetirement) bool {
	if len(history) == 0 {
		return resumeValid(&r, m)
	}
	if r.MachineGeneration > 1024 || len(history) > MaxRetiredResumeAttempts || r.MachineGeneration != m.Source.Generation+int64(len(history))+1 || r.PreviousRetirementSHA256 != history[len(history)-1].SHA256() {
		return false
	}
	legacy := r
	legacy.MachineGeneration = m.Source.Generation + 1
	legacy.PreviousRetirementSHA256 = ""
	if !resumeValid(&legacy, m) {
		return false
	}
	for _, prior := range history {
		if prior.Resume.OperationID == r.OperationID || prior.Resume.AssignmentID == r.AssignmentID {
			return false
		}
	}
	return true
}

// A retry cannot exit before the retirement that authorized its claim.
// Check this before projecting the retry onto the v1 phase rules, which
// only know about the source exit.
func (o Ownership) exitPredatesRetirement(at time.Time) bool {
	n := len(o.RetiredAttempts)
	return n > 0 && at.Before(o.RetiredAttempts[n-1].RetiredAt)
}

func (o Ownership) validRetryOwnership(m Manifest) bool {
	if o.Version != 2 || o.CheckpointID != m.CheckpointID || o.ManifestSHA256 != m.SHA256() || len(o.RetiredAttempts) == 0 || len(o.RetiredAttempts) > MaxRetiredResumeAttempts || !exitValid(o.SourceExit, m, m.Source.StartOperationID, m.Source.StartCommandSHA256) {
		return false
	}
	for i, r := range o.RetiredAttempts {
		if r.Version != 1 || r.ManifestSHA256 != m.SHA256() || !ownerDigest.MatchString(r.ReceiptSHA256) || !ownerDigest.MatchString(r.QuarantineSHA256) || r.RetainedDiskMiB < 0 || r.RetainedDiskMiB > 1<<40 || r.RetiredAt.IsZero() || r.RetiredAt.Before(o.SourceExit.ExitedAt) || !resumeValidAfterRetirements(r.Resume, m, o.RetiredAttempts[:i]) {
			return false
		}
		if i > 0 && r.RetiredAt.Before(o.RetiredAttempts[i-1].RetiredAt) {
			return false
		}
	}
	base := 1 + 2*len(o.RetiredAttempts)
	if o.Resume == nil {
		return ((o.Phase == "resume_retryable" && o.Revision == base) || (o.Phase == "retired" && o.Revision == base+1)) && o.Runtime == nil && o.ResumeExit == nil
	}
	if !resumeValidAfterRetirements(*o.Resume, m, o.RetiredAttempts) {
		return false
	}
	if o.ResumeExit != nil && o.exitPredatesRetirement(o.ResumeExit.ExitedAt) {
		return false
	}
	// Validate the current phase with unchanged v1 phase rules, then apply the
	// exact history-derived revision offset. No generic generation relaxation.
	legacy := o
	legacy.Version = 1
	legacy.RetiredAttempts = nil
	legacy.Revision -= 2 * len(o.RetiredAttempts)
	current := *o.Resume
	current.MachineGeneration = m.Source.Generation + 1
	current.PreviousRetirementSHA256 = ""
	legacy.Resume = &current
	return legacy.valid(m)
}

// RecordUnlaunchedResumeRetirement is a durable exact-receipt store update only.
// It never classifies liveness, moves files, releases quotas, or grants a retry.
func (s *Store) RecordUnlaunchedResumeRetirement(ctx context.Context, id, pin string, receipt UnlaunchedResumeRetirement) (Ownership, error) {
	var out Ownership
	receipt.RetiredAt = receipt.RetiredAt.UTC()
	err := s.withOwned(ctx, func(fd int) error {
		m, e := verifyLocked(ctx, fd, id, pin)
		if e != nil {
			return e
		}
		o, ok, e := readOwnership(fd, m)
		if e != nil {
			return e
		}
		if !ok {
			return ErrRecoveryRequired
		}
		o, e = o.WithUnlaunchedRetirement(m, receipt)
		if e != nil {
			return e
		}
		if e = writeOwnership(fd, m, o); e != nil {
			return e
		}
		out = o
		return nil
	})
	return out, err
}

// ValidFor validates the complete bounded ownership chain, not execution authority.
func (o Ownership) ValidFor(m Manifest) bool { return m.Valid() && o.valid(m) }

// ResumeIdentityValidFor validates a successor against a fully validated history.
func ResumeIdentityValidFor(r ResumeIdentity, m Manifest, history []UnlaunchedResumeRetirement, sourceExit ExitProof) bool {
	if len(history) == 0 {
		return resumeValid(&r, m)
	}
	o := Ownership{Version: 2, CheckpointID: m.CheckpointID, ManifestSHA256: m.SHA256(), Revision: 1 + 2*len(history), Phase: "resume_retryable", SourceExit: &sourceExit, RetiredAttempts: history}
	return o.ValidFor(m) && resumeValidAfterRetirements(r, m, history)
}

// WithUnlaunchedRetirement is the pure, exact transition shared with the control
// plane. It validates history integrity; it does not authenticate executor proof.
func (o Ownership) WithUnlaunchedRetirement(m Manifest, receipt UnlaunchedResumeRetirement) (Ownership, error) {
	if !o.ValidFor(m) {
		return Ownership{}, ErrInvalid
	}
	receipt.RetiredAt = receipt.RetiredAt.UTC()
	for _, prior := range o.RetiredAttempts {
		if prior.Resume.OperationID == receipt.Resume.OperationID {
			if prior != receipt {
				return Ownership{}, ErrConflict
			}
			return o, nil
		}
	}
	if o.Phase != "resume_claimed" || o.Resume == nil || *o.Resume != receipt.Resume || o.Runtime != nil || o.ResumeExit != nil || len(o.RetiredAttempts) >= MaxRetiredResumeAttempts {
		return Ownership{}, ErrConflict
	}
	o.RetiredAttempts = append(append([]UnlaunchedResumeRetirement(nil), o.RetiredAttempts...), receipt)
	o.Version = 2
	o.Revision++
	o.Phase = "resume_retryable"
	o.Resume = nil
	if !o.valid(m) {
		return Ownership{}, ErrInvalid
	}
	return o, nil
}

func sameOwnership(a, b Ownership) bool {
	x, e := json.Marshal(a)
	y, f := json.Marshal(b)
	return e == nil && f == nil && string(x) == string(y)
}
