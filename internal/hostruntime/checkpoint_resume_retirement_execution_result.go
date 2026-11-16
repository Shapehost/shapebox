package hostruntime

// AcceptsResult distinguishes fresh completion from repairing a previously
// published receipt. The signed execution envelope binds either the exact
// current preparation or the immutable historical result digest. A valid command
// alone never authorizes substitution of a different inventory or receipt.
func (e CheckpointResumeRetirementExecution) AcceptsResult(r CheckpointResumeRetirementResult) bool {
	if !e.Valid() || !r.ValidFor(e.Command) {
		return false
	}
	if e.Preparation.ExistingResultSHA256 != "" {
		return r.SHA256() == e.Preparation.ExistingResultSHA256
	}
	return r.Preparation == e.Preparation
}
