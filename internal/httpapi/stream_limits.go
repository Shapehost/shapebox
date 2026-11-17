package httpapi

import (
	"net/http"

	"github.com/ccycv/agents-cloud/internal/streamlimit"
)

// scopeSession refuses a third operation-event stream on one auth session.
const scopeSession streamlimit.Scope = "session"

// Browser stream pool capacities. Each pool also caps one user and one project
// at the configured stream shares (config.StreamShares, default 25 % / 50 %).
// Slots are taken only after the cookie and the resource are authorized and
// are released by defer on every exit path.
const (
	terminalStreamCapacity    = 64
	desktopStreamCapacity     = 8
	fileStreamCapacity        = 8
	previewManagementCapacity = 16
)

// poolRefused is the typed refusal: the pool's existing error code plus the
// bound that refused (global, project, user or session).
func poolRefused(w http.ResponseWriter, code string, scope streamlimit.Scope) {
	w.Header().Set("Retry-After", "2")
	writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": code, "scope": string(scope)})
}
