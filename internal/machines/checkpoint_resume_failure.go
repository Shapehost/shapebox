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
type CheckpointResumeFailureReport struct {
	Version       int                      `json:"version"`
	CheckpointID  string                   `json:"checkpoint_id"`
	OperationID   string                   `json:"operation_id"`
	CommandSHA256 string                   `json:"command_sha256"`
	Cause         hostruntime.FailureCause `json:"cause"`
}

// Valid checks the report's shape before any identity or database work.
func (r CheckpointResumeFailureReport) Valid() bool {
	return r.Version == 1 && commandID.MatchString(r.CheckpointID) && commandID.MatchString(r.OperationID) && resumeFailureDigest.MatchString(r.CommandSHA256) && r.Cause.Valid()
}
