package hostruntime

import (
	"github.com/shapehost/shapebox/internal/checkpoint"
	"time"
)

// CheckpointTransitionProbe requests a bounded observation of an already-recorded
// transition runtime. It is neither execution authority nor a terminal receipt.
type CheckpointTransitionProbe struct {
	Version     int                            `json:"version"`
	ChallengeID string                         `json:"challenge_id"`
	Manifest    checkpoint.Manifest            `json:"manifest"`
	Ownership   checkpoint.TransitionOwnership `json:"ownership"`
	IssuedAt    time.Time                      `json:"issued_at"`
	ExpiresAt   time.Time                      `json:"expires_at"`
}

func (q CheckpointTransitionProbe) Valid() bool {
	return q.Version == 1 && operationPattern.MatchString(q.ChallengeID) && q.Ownership.ValidFor(q.Manifest) && q.Ownership.Phase == "transition_running" && q.Ownership.Runtime != nil && q.ChallengeID != q.Ownership.Resume.OperationID && q.ChallengeID != q.Ownership.Transition.TransitionID && checkpointTime(q.IssuedAt) && !q.IssuedAt.Before(q.Ownership.PriorOwnership.RetiredAttempts[len(q.Ownership.PriorOwnership.RetiredAttempts)-1].RetiredAt) && checkpointTime(q.ExpiresAt) && q.ExpiresAt.After(q.IssuedAt) && q.ExpiresAt.Sub(q.IssuedAt) <= 30*time.Second && checkpointPrelaunchBounded(q)
}
func (q CheckpointTransitionProbe) ValidAt(now time.Time) bool {
	return q.Valid() && !now.Before(q.IssuedAt) && now.Before(q.ExpiresAt)
}
func (q CheckpointTransitionProbe) SHA256() string {
	if !q.Valid() {
		return ""
	}
	return checkpointPrelaunchHash("agents-cloud/checkpoint-transition-probe/v1", q)
}

type CheckpointTransitionProbeResult struct {
	Version        int                       `json:"version"`
	Probe          CheckpointTransitionProbe `json:"probe"`
	PreparedSHA256 string                    `json:"prepared_sha256"`
	LaunchedSHA256 string                    `json:"launched_sha256"`
	ObservedAt     time.Time                 `json:"observed_at"`
	Classification string                    `json:"classification"`
}

func (r CheckpointTransitionProbeResult) ValidFor(q CheckpointTransitionProbe) bool {
	return q.Valid() && r.Version == 1 && r.Probe.SHA256() == q.SHA256() && digestPattern.MatchString(r.PreparedSHA256) && digestPattern.MatchString(r.LaunchedSHA256) && checkpointTime(r.ObservedAt) && q.ValidAt(r.ObservedAt) && r.Classification == "dead_transition_requires_terminal_authority"
}
