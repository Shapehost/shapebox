package hostruntime

import (
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/executiongrant"
)

// TransitionOwnershipObservationRequest asks only for an already recorded exact
// terminal owner. It cannot authorize exit, quarantine, deletion or debt release.
type TransitionOwnershipObservationRequest struct {
	Version     int                    `json:"version"`
	ChallengeID string                 `json:"challenge_id"`
	Resume      TransitionResumeResult `json:"resume"`
	IssuedAt    time.Time              `json:"issued_at"`
	ExpiresAt   time.Time              `json:"expires_at"`
}

func (q TransitionOwnershipObservationRequest) Valid() bool {
	return q.Version == 1 && operationPattern.MatchString(q.ChallengeID) && q.Resume.ValidFor(q.Resume.Command) && checkpointTime(q.IssuedAt) && checkpointTime(q.ExpiresAt) && !q.IssuedAt.Before(q.Resume.CompletedAt) && q.ExpiresAt.After(q.IssuedAt) && q.ExpiresAt.Sub(q.IssuedAt) <= 30*time.Second && checkpointPrelaunchBounded(q)
}
func (q TransitionOwnershipObservationRequest) ValidAt(now time.Time) bool {
	return q.Valid() && !now.Before(q.IssuedAt) && now.Before(q.ExpiresAt)
}
func (q TransitionOwnershipObservationRequest) SHA256() string {
	if !q.Valid() {
		return ""
	}
	return checkpointPrelaunchHash("agents-cloud/transition-ownership-observation-request/v1", q)
}

type TransitionOwnershipObservationResult struct {
	Version         int                                   `json:"version"`
	Request         TransitionOwnershipObservationRequest `json:"request"`
	Ownership       checkpoint.TransitionOwnership        `json:"ownership"`
	ExecutionGrant  executiongrant.Grant                  `json:"execution_grant"`
	PreparedSHA256  string                                `json:"prepared_sha256"`
	LaunchedSHA256  string                                `json:"launched_sha256"`
	ExitProofSHA256 string                                `json:"exit_proof_sha256"`
	ObservedAt      time.Time                             `json:"observed_at"`
}

func (r TransitionOwnershipObservationResult) ValidFor(q TransitionOwnershipObservationRequest) bool {
	c, o, g := q.Resume.Command, r.Ownership, r.ExecutionGrant.Payload
	if r.Version != 1 || !q.Valid() || r.Request.SHA256() != q.SHA256() || !q.ValidAt(r.ObservedAt) || !o.ValidFor(c.Manifest) || o.Phase != "transition_exited" || o.Runtime == nil || *o.Runtime != q.Resume.Runtime || o.ResumeExit == nil || o.ResumeExit.ExitedAt.Before(q.Resume.Status.StartedAt) || o.ResumeExit.Runtime != q.Resume.Runtime || o.Resume != c.ResumeIdentity() || o.Transition != c.Proof || checkpoint.OwnershipSHA256(o.PriorOwnership) != checkpoint.OwnershipSHA256(c.PriorOwnership) || r.ObservedAt.Before(o.ResumeExit.ExitedAt) || !digestPattern.MatchString(r.PreparedSHA256) || !digestPattern.MatchString(r.LaunchedSHA256) || r.ExitProofSHA256 != snapshotHash(*o.ResumeExit) || !checkpointPrelaunchBounded(r) {
		return false
	}
	return r.ExecutionGrant.Signature != "" && g.Scope == executiongrant.CheckpointTransitionResumeScope && g.CommandSHA256 == q.Resume.ExecutionSHA256 && g.NodeID == c.Evidence.NodeID && g.NodeGenerationSHA256 == c.Identity.NodeGenerationSHA256 && g.OperationID == c.Identity.OperationID && !q.Resume.Status.StartedAt.Before(g.IssuedAt) && q.Resume.Status.StartedAt.Before(g.ExpiresAt)
}
func (r TransitionOwnershipObservationResult) ValidForIssuer(q TransitionOwnershipObservationRequest, public string) bool {
	c := q.Resume.Command
	return r.ValidFor(q) && executiongrant.VerifyCheckpointFor(public, r.ExecutionGrant, executiongrant.CheckpointTransitionResumeScope, q.Resume.ExecutionSHA256, c.Evidence.NodeID, c.Identity.NodeGenerationSHA256, c.Identity.OperationID, r.ExecutionGrant.Payload.IssuedAt) == nil
}
func (r TransitionOwnershipObservationResult) SHA256() string {
	if !r.ValidFor(r.Request) {
		return ""
	}
	return checkpointPrelaunchHash("agents-cloud/transition-ownership-observation-result/v1", r)
}
