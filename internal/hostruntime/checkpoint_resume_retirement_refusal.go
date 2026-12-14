package hostruntime

import "time"

// Typed reasons a helper durably refuses a resume retirement command at
// preparation (CKP-103). Each one is decided under the manager and checkpoint
// abort locks, against the immutable command, and only while no retirement
// history (intent, plan, receipt, quarantine or disposal) exists for the
// claimed attempt.
const (
	// The command's historical helper or provenance digest is not the
	// helper's configured retirement policy.
	ResumeRetirementRefusedPolicy = "historical_policy_mismatch"
	// A version 2 policy found no matching provenance digest in a complete,
	// signed capture inventory. This says nothing about the cause of absence.
	ResumeRetirementRefusedProvenance = "historical_provenance_not_found"
	// The protected store ownership is readable and differs from the
	// command's operator-supplied ExpectedOwnership.
	ResumeRetirementRefusedOwnership = "expected_ownership_mismatch"
	// The machine's manager holds a live session other than the retained
	// exited source session of this checkpoint.
	ResumeRetirementRefusedSession = "active_session"
)

func resumeRetirementRefusalReason(reason string) bool {
	switch reason {
	case ResumeRetirementRefusedPolicy, ResumeRetirementRefusedProvenance, ResumeRetirementRefusedOwnership, ResumeRetirementRefusedSession:
		return true
	}
	return false
}

// CheckpointResumeRetirementRefusal is the helper's durable receipt that it
// refused one retirement command before any retirement intent of the claimed
// attempt existed. It is also a tombstone: the helper never prepares or
// executes that command again. It releases nothing on the helper; the control
// plane only settles the admitted retirement back to resuming, keeping the
// attempt, its copy and every reservation exactly as they were.
//
// RequestSHA256 names the preparation request under which it was first
// stamped. A later preparation of the same command replays it unchanged.
type CheckpointResumeRetirementRefusal struct {
	Version       int                               `json:"version"`
	Command       CheckpointResumeRetirementCommand `json:"command"`
	RequestSHA256 string                            `json:"request_sha256"`
	Reason        string                            `json:"reason"`
	RefusedAt     time.Time                         `json:"refused_at"`
}

// ValidFor binds the refusal to exactly command c.
func (r CheckpointResumeRetirementRefusal) ValidFor(c CheckpointResumeRetirementCommand) bool {
	if !c.Valid() {
		return false
	}
	return r.Version == 1 && r.Command.SHA256() == c.digest() && digestPattern.MatchString(r.RequestSHA256) && resumeRetirementRefusalReason(r.Reason) && checkpointTime(r.RefusedAt) && !r.RefusedAt.Before(c.IssuedAt) && checkpointPrelaunchBounded(r)
}

// StampedUnder reports that the refusal was stamped under preparation
// request q, inside its window.
func (r CheckpointResumeRetirementRefusal) StampedUnder(q CheckpointResumeRetirementPreparationRequest) bool {
	return q.Valid() && r.ValidFor(q.Command) && r.RequestSHA256 == q.SHA256() && !r.RefusedAt.Before(q.IssuedAt) && r.RefusedAt.Before(q.ExpiresAt)
}

func (r CheckpointResumeRetirementRefusal) SHA256() string {
	if !r.ValidFor(r.Command) {
		return ""
	}
	return checkpointPrelaunchHash("agents-cloud/checkpoint-resume-retirement-refusal/v1", r)
}

// CheckpointResumeRetirementRefusedError is the typed preparation outcome
// carrying a durable refusal. Refusal.ExistingResultSHA256 is the helper-set
// replay marker: set only when the preparation returned a refusal it read
// from its own disk for the same command. It never crosses the wire.
type CheckpointResumeRetirementRefusedError struct {
	Refusal ExecutedReceipt[CheckpointResumeRetirementRefusal]
}

func (e *CheckpointResumeRetirementRefusedError) Error() string {
	return "checkpoint resume retirement refused: " + e.Refusal.Result.Reason
}

// Unwrap keeps a refusal an ErrRecoveryRequired for every caller that does
// not know the typed refusal: the preparation is refused either way.
func (e *CheckpointResumeRetirementRefusedError) Unwrap() error { return ErrRecoveryRequired }
