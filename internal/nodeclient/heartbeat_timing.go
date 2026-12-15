package nodeclient

import (
	"log/slog"
	"time"
)

// Keep only the preceding acknowledged attempt, including one whose
// qualification deferred. These monotonic samples never affect readiness.
type heartbeatTiming struct {
	post, ack, end time.Time
}

// Report slow pairs after the second qualification, so logging cannot
// delay either POST or inline qualification in the measured interval.
func (h heartbeatTiming) logSpacing(start, post time.Time) {
	if h.post.IsZero() || post.Sub(h.post) < time.Minute {
		return
	}
	slog.Info("heartbeat_spacing",
		"spacing_us", post.Sub(h.post).Microseconds(),
		"previous_post_us", h.ack.Sub(h.post).Microseconds(),
		"previous_after_ack_us", h.end.Sub(h.ack).Microseconds(),
		"between_attempts_us", start.Sub(h.end).Microseconds(),
		"before_post_us", post.Sub(start).Microseconds())
}
