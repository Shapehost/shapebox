package httpapi

import (
	"net/http"
	"strings"

	"github.com/shapehost/shapebox/internal/machines"
)

// nodeMaintenanceRequest serves the read-only drain/upgrade assessment and the
// typed maintenance-mode transition for one node. Platform administrators
// only.
func (h *Handler) nodeMaintenanceRequest(w http.ResponseWriter, r *http.Request, actor string) bool {
	path := r.URL.Path
	plan := strings.HasSuffix(path, "/maintenance-plan")
	mode := strings.HasSuffix(path, "/maintenance-mode")
	if !strings.HasPrefix(path, "/v1/nodes/") || !plan && !mode {
		return false
	}
	parts := strings.Split(strings.TrimPrefix(path, "/v1/nodes/"), "/")
	if len(parts) != 2 || parts[0] == "" || h.machines == nil {
		failure(w, 404, "not_found")
		return true
	}
	if plan {
		if r.Method != http.MethodGet {
			failure(w, 405, "method_not_allowed")
			return true
		}
		p, e := h.machines.NodeMaintenancePlan(r.Context(), actor, parts[0])
		if e != nil {
			machineError(w, e)
			return true
		}
		writeJSON(w, 200, p)
		return true
	}
	if r.Method != http.MethodPost {
		failure(w, 405, "method_not_allowed")
		return true
	}
	var input machines.NodeMaintenanceTransition
	if !decode(w, r, &input) {
		return true
	}
	result, e := h.machines.SetNodeMaintenanceMode(r.Context(), actor, parts[0], input)
	if e != nil {
		machineError(w, e)
		return true
	}
	writeJSON(w, 200, result)
	return true
}
