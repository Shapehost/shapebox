package httpapi

import (
	"context"
	"net/http"
	"sync"
	"time"
)

// readinessCacheTTL bounds how often unauthenticated probes can reach the
// database. Concurrent probes share one in-flight check.
const readinessCacheTTL = time.Second
const readinessTimeout = 2 * time.Second

type readinessState struct {
	mu      sync.Mutex
	checked time.Time
	ready   bool
}

// readyz is distinct from /healthz (process liveness). It answers 503 while
// PostgreSQL is unreachable or read-only so load balancers and drills can
// observe that the control plane is refusing durable mutations; it never
// reports success from a cached result older than readinessCacheTTL.
func (h *Handler) readyz(w http.ResponseWriter, r *http.Request) {
	if h.readiness.check(r.Context(), h.service.Ready) {
		writeJSON(w, 200, map[string]string{"status": "ready"})
		return
	}
	failure(w, 503, "database_unavailable")
}

func (s *readinessState) check(ctx context.Context, ready func(context.Context) error) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if !s.checked.IsZero() && now.Sub(s.checked) >= 0 && now.Sub(s.checked) < readinessCacheTTL {
		return s.ready
	}
	// The shared result must not depend on whichever unauthenticated caller
	// happened to trigger the probe: a client that disconnects mid-probe would
	// otherwise cache a false 503 for every other caller until the TTL ends.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), readinessTimeout)
	defer cancel()
	s.ready = ready(ctx) == nil
	s.checked = time.Now()
	return s.ready
}
