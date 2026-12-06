package hostruntime

import (
	"errors"
	"fmt"
)

// ErrSuspendIntentRetained is the refusal of a suspend whose source already
// has a retained suspend intent without a receipt
// (persistent_checkpoint_manager.go, "Any prior intent requires explicit
// reconciliation"). It still matches ErrRecoveryRequired, so every caller
// that refused before refuses now; only the suspend failure cause names it
// (class "intent_retained", CKP-105 follow-up slice S1).
var ErrSuspendIntentRetained = fmt.Errorf("%w: suspend intent retained", ErrRecoveryRequired)

// ErrSuspendAborted refuses a suspend whose operation or checkpoint an
// abort settled (CKP-105 S3): the aborted ID never publishes. It is a profile
// conflict, not a retained intent: nothing about it can recover.
var ErrSuspendAborted = fmt.Errorf("%w: suspend operation or checkpoint aborted", ErrProfileConflict)

// SuspendIntentRetainedClass is the FailureCause class of
// ErrSuspendIntentRetained. A retry of that suspend can never succeed.
const SuspendIntentRetainedClass = "intent_retained"

// suspendFailureStages name the steps of a suspend after its durable intent
// (docs/design/checkpoint-post-pause-recovery.md §6). A failure at any of
// them leaves the intent retained; they appear only in suspend causes.
var suspendFailureStages = enumSet("pre_pause", "pause", "paused_check", "outputs_absent", "snapshot_create", "copy", "final_paused", "network", "publish", "exit", "receipt")

// SuspendFailureStages lists suspendFailureStages in their fixed order.
func SuspendFailureStages() []string {
	return []string{"pre_pause", "pause", "paused_check", "outputs_absent", "snapshot_create", "copy", "final_paused", "network", "publish", "exit", "receipt"}
}

// SuspendOnlyStage reports whether stage is named only by suspend causes; a
// resume report never carries one.
func SuspendOnlyStage(stage string) bool { return suspendFailureStages[stage] }

// CheckpointSuspendFailure preserves the original error while naming the
// fixed suspend step after the intent at which it failed. Like
// CheckpointResumeFailure its Stage is read only through
// CheckpointSuspendFailureCause, never from error text.
type CheckpointSuspendFailure struct {
	Stage string
	Err   error
}

func (e *CheckpointSuspendFailure) Error() string { return e.Err.Error() }
func (e *CheckpointSuspendFailure) Unwrap() error { return e.Err }

// checkpointSuspendFailure tags err with stage. The innermost tag wins, so a
// step that tagged its own failure keeps its name through outer wrappers.
func checkpointSuspendFailure(stage string, err error) error {
	if err == nil {
		return nil
	}
	var existing *CheckpointSuspendFailure
	if errors.As(err, &existing) {
		return err
	}
	return &CheckpointSuspendFailure{Stage: stage, Err: err}
}

// SuspendFailureCauseRetained reports whether c is a suspend cause that
// leaves a retained intent: a post-intent stage, or the intent_retained
// refusal. These are the causes a node reports to the control plane
// (suspend-failure); every other suspend failure happened before the intent
// and the delivery may still retry it.
func SuspendFailureCauseRetained(c FailureCause) bool {
	return c.Valid() && (suspendFailureStages[c.Stage] || c.Class == SuspendIntentRetainedClass)
}
