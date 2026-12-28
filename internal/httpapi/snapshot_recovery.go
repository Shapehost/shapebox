package httpapi

import (
	"net/http"
	"net/url"
	"strings"

	"github.com/shapehost/shapebox/internal/machines"
)

// Only the opt-in GET may use the two paging parameters. The original
// route keeps its complete-catalog contract for existing clients.
func snapshotRecoveryQuery(r *http.Request) bool {
	if r.Method != http.MethodGet || r.URL.ForceQuery || r.URL.RawPath != "" || len(r.URL.RawQuery) > 128 {
		return false
	}
	parts := strings.Split(r.URL.Path, "/")
	if len(parts) != 5 || parts[0] != "" || parts[1] != "v1" || parts[2] != "projects" || parts[3] == "" || parts[4] != "snapshot-recovery" {
		return false
	}
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(q["restore_page"]) != 1 || q.Get("restore_page") != "1" {
		return false
	}
	if len(q) == 1 {
		return true
	}
	before := q.Get("restore_before")
	return len(q) == 2 && len(q["restore_before"]) == 1 && len(before) == 32 && strings.Trim(before, "0123456789abcdef") == ""
}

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
	var v machines.SnapshotRecoveryView
	var e error
	if r.URL.RawQuery == "" {
		v, e = h.machines.SnapshotRecovery(r.Context(), actor, p[0], h.publicationBackend)
	} else {
		v, e = h.machines.SnapshotRecoveryPage(r.Context(), actor, p[0], h.publicationBackend, r.URL.Query().Get("restore_before"))
	}
	if e != nil {
		machineError(w, e)
	} else {
		writeJSON(w, 200, v)
	}
	return true
}
