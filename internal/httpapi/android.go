package httpapi

import (
	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/machines"
	"net/http"
	"strings"
)

func (h *Handler) androidRequest(w http.ResponseWriter, r *http.Request, p auth.Principal) bool {
	if !strings.HasPrefix(r.URL.Path, "/v1/projects/") {
		return false
	}
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/v1/projects/"), "/")
	if (len(parts) != 5 && len(parts) != 6) || parts[0] == "" || parts[1] != "machines" || parts[2] == "" || parts[3] != "android" || parts[4] != "actions" {
		return false
	}
	w.Header().Set("Cache-Control", "no-store")
	if h.machines == nil {
		failure(w, 404, "not_found")
		return true
	}
	if len(parts) == 5 && r.Method == http.MethodPost {
		var in struct {
			Key string `json:"key"`
			machines.AndroidInput
		}
		if !decodeExec(w, r, &in) {
			return true
		}
		record, replayed, err := h.machines.AdmitAndroid(r.Context(), p, parts[0], parts[2], in.Key, in.AndroidInput)
		if err != nil {
			machineError(w, err)
			return true
		}
		writeJSON(w, 202, map[string]any{"operation": record, "replayed": replayed})
		return true
	}
	if len(parts) == 6 && parts[5] != "" && r.Method == http.MethodGet {
		record, err := h.machines.GetAndroid(r.Context(), p, parts[0], parts[2], parts[5])
		if err != nil {
			machineError(w, err)
			return true
		}
		writeJSON(w, 200, record)
		return true
	}
	failure(w, 405, "method_not_allowed")
	return true
}
