package nodeclient

import "github.com/ccycv/agents-cloud/internal/hostruntime"

// A stable retirement command is the journal identity. Preparation sessions may
// expire; their authority never changes which failed attempt is being retired.
// Persist execution intent before calling the helper and receipt before delivery.
type resumeRetirementState struct {
	Command         hostruntime.CheckpointResumeRetirementCommand             `json:"command"`
	Request         *hostruntime.CheckpointResumeRetirementPreparationRequest `json:"request,omitempty"`
	Preparation     *hostruntime.CheckpointResumeRetirementPreparation        `json:"preparation,omitempty"`
	ExecutionIntent bool                                                      `json:"execution_intent,omitempty"`
	Result          *hostruntime.CheckpointResumeRetirementResult             `json:"result,omitempty"`
}

func (s checkpointState) validResumeRetirement() bool {
	r := s.ResumeRetirement
	if r == nil || s.Version != 1 || !r.Command.Valid() || s.SHA256 != r.Command.SHA256() || s.CheckpointID != r.Command.Resume.Manifest.CheckpointID {
		return false
	}
	// Disallow every other checkpoint phase payload, including future additions.
	rest := s
	rest.ResumeRetirement = nil
	rest.Version = 0
	rest.Phase = ""
	rest.CheckpointID = ""
	rest.SHA256 = ""
	rest.Intent = false
	rest.Completed = false
	if rest != (checkpointState{}) {
		return false
	}
	if r.Request != nil && (!r.Request.Valid() || r.Request.Command.SHA256() != s.SHA256) {
		return false
	}
	if r.Preparation != nil && (r.Request == nil || !r.Preparation.ValidFor(r.Command) || r.Preparation.RequestSHA256 != r.Request.SHA256() || !r.Preparation.ExpiresAt.Equal(r.Request.ExpiresAt) || r.Preparation.PreparedAt.Before(r.Request.IssuedAt)) {
		return false
	}
	if r.ExecutionIntent && (!s.Intent || r.Preparation == nil) {
		return false
	}
	// Lookup can recover an already durable result without a locally retained
	// preparation session. The exact command and full result remain validated.
	if r.Result != nil && (!s.Intent || !r.Result.ValidFor(r.Command)) {
		return false
	}
	return !s.Completed || r.Result != nil
}
