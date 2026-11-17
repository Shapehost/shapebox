package httpapi

import (
	"net/http"
	"strings"
)

// nodeMaintenanceRequest serves the read-only drain/upgrade assessment for
// one node. Platform administrators only; it never mutates state.
func (h *Handler) nodeMaintenanceRequest(w http.ResponseWriter, r *http.Request, actor string) bool {
	path := r.URL.Path
	if !strings.HasPrefix(path, "/v1/nodes/") || !strings.HasSuffix(path, "/maintenance-plan") {
		return false
	}
	parts := strings.Split(strings.TrimPrefix(path, "/v1/nodes/"), "/")
	if len(parts) != 2 || parts[0] == "" || h.machines == nil {
		failure(w, 404, "not_found")
		return true
	}
	if r.Method != http.MethodGet {
		failure(w, 405, "method_not_allowed")
		return true
	}
	plan, e := h.machines.NodeMaintenancePlan(r.Context(), actor, parts[0])
	if e != nil {
		machineError(w, e)
		return true
	}
	writeJSON(w, 200, plan)
	return true
}
