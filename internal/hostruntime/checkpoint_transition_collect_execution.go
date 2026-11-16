package hostruntime

import "time"

// TransitionCollectExecution gives one immutable collection command a bounded
// delivery identity. Retried delivery may use a new grant; it cannot change the
// collection command or authorize a different physical operation.
type TransitionCollectExecution struct {
	Version    int                      `json:"version"`
	Command    TransitionCollectCommand `json:"command"`
	DeliveryID string                   `json:"delivery_id"`
	IssuedAt   time.Time                `json:"issued_at"`
	ExpiresAt  time.Time                `json:"expires_at"`
}

func (e TransitionCollectExecution) Valid() bool {
	return e.Version == 1 && e.Command.Valid() && operationPattern.MatchString(e.DeliveryID) && checkpointTime(e.IssuedAt) && checkpointTime(e.ExpiresAt) && !e.IssuedAt.Before(e.Command.IssuedAt) && e.ExpiresAt.After(e.IssuedAt) && e.ExpiresAt.Sub(e.IssuedAt) <= 30*time.Second && checkpointPrelaunchBounded(e)
}
func (e TransitionCollectExecution) SHA256() string {
	if !e.Valid() {
		return ""
	}
	return checkpointPrelaunchHash("agents-cloud/checkpoint-transition-collect-execution/v1", e)
}
func (e TransitionCollectExecution) AcceptsResult(r TransitionCollectResult) bool {
	return e.Valid() && r.ValidFor(e.Command) && !r.Collection.CollectedAt.Before(e.IssuedAt) && !r.CompletedAt.Before(e.IssuedAt) && r.CompletedAt.Before(e.ExpiresAt)
}
