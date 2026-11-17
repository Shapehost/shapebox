package hostruntime

import "time"

// TransitionCleanupExecution gives one immutable cleanup command a bounded
// delivery identity. Retried delivery may use a new grant; it cannot change the
// cleanup command or authorize a different physical operation.
type TransitionCleanupExecution struct {
	Version    int                      `json:"version"`
	Command    TransitionCleanupCommand `json:"command"`
	DeliveryID string                   `json:"delivery_id"`
	IssuedAt   time.Time                `json:"issued_at"`
	ExpiresAt  time.Time                `json:"expires_at"`
}

func (e TransitionCleanupExecution) Valid() bool {
	return e.Version == 1 && e.Command.Valid() && operationPattern.MatchString(e.DeliveryID) && checkpointTime(e.IssuedAt) && checkpointTime(e.ExpiresAt) && !e.IssuedAt.Before(e.Command.IssuedAt) && e.ExpiresAt.After(e.IssuedAt) && e.ExpiresAt.Sub(e.IssuedAt) <= 30*time.Second && transitionCleanupBounded(e)
}
func (e TransitionCleanupExecution) SHA256() string {
	if !e.Valid() {
		return ""
	}
	return transitionCleanupHash("agents-cloud/checkpoint-transition-cleanup-execution/v1", e)
}
func (e TransitionCleanupExecution) AcceptsResult(r TransitionCleanupResult) bool {
	return e.Valid() && r.ValidFor(e.Command) && !r.Deleted.DeletedAt.Before(e.IssuedAt) && !r.CompletedAt.Before(e.IssuedAt) && r.CompletedAt.Before(e.ExpiresAt)
}
