package httpapi

import (
	"net/http"

	"github.com/shapehost/shapebox/internal/streamlimit"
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

// Node relay pools (desktop, file stream, preview): control connections and
// data connections per process, each also capped per node
// (request_limits.node_relay_percent). Data connections are taken before the
// node's stream is attributed to a project; the project share of a data pool
// is enforced by the browser pool that feeds it (TestBrowserPoolsBoundRelayDataShares):
// desktop and file streams hold at most their 50 % share of 8 browser slots
// (4 of 16 data connections), and the preview gateway caps a project at the
// project share of previewrelay.DataCapacity (previewgateway.newSlots).
const (
	relayControlCapacity = 64
	relayDataCapacity    = 16
)

// poolRefused is the typed refusal: the pool's existing error code plus the
// bound that refused (global, project, user or session).
func poolRefused(w http.ResponseWriter, code string, scope streamlimit.Scope) {
	w.Header().Set("Retry-After", "2")
	writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": code, "scope": string(scope)})
}
