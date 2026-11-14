package httpapi

import (
	"net/http"
	"strings"
)

func (h *Handler) snapshotRecoveryRequest(w http.ResponseWriter, r *http.Request, actor string) bool {
	if !strings.HasPrefix(r.URL.Path, "/v1/projects/") {
		return false
	}
	p := strings.Split(strings.TrimPrefix(r.URL.Path, "/v1/projects/"), "/")
	if len(p) != 2 || p[0] == "" || p[1] != "snapshot-recovery" {
		return false
	}
	w.Header().Set("Cache-Control", "no-store")
	if h.machines == nil {
		failure(w, 404, "not_found")
		return true
	}
	if r.Method != http.MethodGet {
		failure(w, 405, "method_not_allowed")
		return true
	}
	v, e := h.machines.SnapshotRecovery(r.Context(), actor, p[0], h.publicationBackend)
	if e != nil {
		machineError(w, e)
	} else {
		writeJSON(w, 200, v)
	}
	return true
}
