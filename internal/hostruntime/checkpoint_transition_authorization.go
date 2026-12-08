package hostruntime

import (
	"github.com/shapehost/shapebox/internal/executiongrant"
	"time"
)

// TransitionExecutionAuthorization is durably recorded before any runnable child.
// Historical verification proves what was authorized, not current launch rights.
type TransitionExecutionAuthorization struct {
	Version   int                       `json:"version"`
	Execution TransitionResumeExecution `json:"execution"`
	Grant     executiongrant.Grant      `json:"grant"`
}

func (a TransitionExecutionAuthorization) Valid(public string) bool {
	e, g := a.Execution, a.Grant
	c := e.Request.Command
	return a.Version == 1 && e.Valid() && !g.Payload.IssuedAt.Before(e.Preparation.PreparedAt) && !g.Payload.ExpiresAt.After(e.Preparation.ExpiresAt) && executiongrant.VerifyCheckpointFor(public, g, executiongrant.CheckpointTransitionResumeScope, e.SHA256(), c.Evidence.NodeID, c.Identity.NodeGenerationSHA256, c.Identity.OperationID, g.Payload.IssuedAt) == nil && checkpointPrelaunchBounded(a)
}
func (a TransitionExecutionAuthorization) ValidAt(public string, now time.Time) bool {
	return a.Valid(public) && a.Execution.ValidAt(now) && !now.Before(a.Grant.Payload.IssuedAt) && now.Before(a.Grant.Payload.ExpiresAt)
}
func (a TransitionExecutionAuthorization) GrantSHA256() string { return snapshotHash(a.Grant) }
