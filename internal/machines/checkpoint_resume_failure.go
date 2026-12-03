package machines

// REV_S5 (release/m5-rev-s5-base) backport: only the CKP-12 report types,
// which the node client sends. The CP route, store and migration 0074 are
// not in this release, so a REV_S4-era control plane refuses the node's
// report (403 invalid_origin) and the report stays best-effort: the node
// journal and the helper's response header still carry the cause.

import (
	"regexp"

	"github.com/ccycv/agents-cloud/internal/hostruntime"
)

var resumeFailureDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)

// CheckpointResumeFailureReport is a node's report of the helper's typed cause
// for one failed ordinary resume attempt (CKP-12). It is diagnostic evidence
// only: recording it changes no checkpoint, machine, operation, hold or
// reservation state, authorizes nothing, and is never part of a tenant
// response. The cause holds host-only enums, an errno and a bounded host
// message (hostruntime.FailureCause); guest console bytes stay on the node.
//
// AttemptKind and Phase are optional additions: empty names an ordinary
// resume attempt (the #663 report, byte-identical); ResumeAttemptTransition
// names a transition resume attempt, whose Phase is "prepare" or "launch"
// and whose CommandSHA256 is the transition command's digest. A transition
// attempt is also a checkpoint_resume_attempts row, so both kinds share the
// table.
type CheckpointResumeFailureReport struct {
	Version       int                      `json:"version"`
	CheckpointID  string                   `json:"checkpoint_id"`
	OperationID   string                   `json:"operation_id"`
	CommandSHA256 string                   `json:"command_sha256"`
	AttemptKind   string                   `json:"attempt_kind,omitempty"`
	Phase         string                   `json:"phase,omitempty"`
	Cause         hostruntime.FailureCause `json:"cause"`
}

// ResumeAttemptTransition is the AttemptKind of a transition resume report.
const ResumeAttemptTransition = "transition"

// Valid checks the report's shape before any identity or database work. An
// ordinary report has no phase and never names a transition-only stage.
func (r CheckpointResumeFailureReport) Valid() bool {
	if r.Version != 1 || !commandID.MatchString(r.CheckpointID) || !commandID.MatchString(r.OperationID) || !resumeFailureDigest.MatchString(r.CommandSHA256) || !r.Cause.Valid() {
		return false
	}
	switch r.AttemptKind {
	case "":
		return r.Phase == "" && !hostruntime.TransitionOnlyStage(r.Cause.Stage)
	case ResumeAttemptTransition:
		return r.Phase == "prepare" || r.Phase == "launch"
	}
	return false
}
