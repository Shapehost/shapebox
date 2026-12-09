package httpapi

import (
	"github.com/shapehost/shapebox/internal/hostruntime"
	"net/http"
)

const qualificationProvenanceAuthorizePath = "/v1/nodes/qualification/provenance-authorize"

func (h *Handler) qualificationProvenanceRequest(w http.ResponseWriter, r *http.Request) bool {
	if r.URL.Path != qualificationProvenanceAuthorizePath {
		return false
	}
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost {
		failure(w, 405, "method_not_allowed")
		return true
	}
	if h.machines == nil {
		failure(w, 404, "not_found")
		return true
	}
	if !transitionCanonical(w, r) {
		return true
	}
	var input hostruntime.QualificationProvenance
	if !decodeTransition(w, r, &input) {
		return true
	}
	result, e := h.machines.AuthorizeQualificationProvenance(r.Context(), r.TLS.PeerCertificates[0], input)
	if e != nil {
		machineError(w, e)
	} else {
		writeJSON(w, 200, result)
	}
	return true
}
