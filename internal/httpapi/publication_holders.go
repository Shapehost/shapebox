package httpapi

import (
	"errors"
	"net/http"
	"strings"

	"github.com/ccycv/agents-cloud/internal/machines"
)

// Publication credential holder routes (SNP-06/SNP-13 S1,
// docs/design/publication-credential-holders.md §3.1). Platform
// administrators only; every POST is CSRF-protected and step-up sensitive
// like the other administrator mutations. The records change no collector
// selection in this slice.
//
//	GET  /v1/publication-credential-holders[?node=ID]
//	POST /v1/publication-credential-holders            {"node_id","role"[,"backend"]}
//	POST /v1/publication-credential-holders/{id}/revoke {}
const publicationHoldersPath = "/v1/publication-credential-holders"

func (h *Handler) publicationHolderRequest(w http.ResponseWriter, r *http.Request, actor string) bool {
	path := r.URL.Path
	if path != publicationHoldersPath && !strings.HasPrefix(path, publicationHoldersPath+"/") {
		return false
	}
	if h.machines == nil {
		failure(w, 404, "not_found")
		return true
	}
	if path == publicationHoldersPath {
		switch r.Method {
		case http.MethodGet:
			query := r.URL.Query()
			for k := range query {
				if k != "node" {
					failure(w, 400, "invalid_request")
					return true
				}
			}
			if len(query["node"]) > 1 {
				failure(w, 400, "invalid_request")
				return true
			}
			v, e := h.machines.ListPublicationCredentialHolders(r.Context(), actor, query.Get("node"))
			if e != nil {
				publicationHolderError(w, e)
				return true
			}
			writeJSON(w, 200, v)
		case http.MethodPost:
			// Backend defaults to this control plane's configured destination
			// identity, the one its publications record at admission.
			var in struct {
				NodeID  string                       `json:"node_id"`
				Role    string                       `json:"role"`
				Backend *machines.PublicationBackend `json:"backend,omitempty"`
			}
			if !decode(w, r, &in) {
				return true
			}
			backend := h.publicationBackend
			if in.Backend != nil {
				backend = *in.Backend
			} else if !backend.Enabled {
				failure(w, 409, machines.HolderRefusalBackendUnavailable)
				return true
			}
			v, replay, e := h.machines.GrantPublicationCredentialHolder(r.Context(), actor, in.NodeID, backend, in.Role)
			if e != nil {
				publicationHolderError(w, e)
				return true
			}
			writeJSON(w, 200, map[string]any{"holder": v, "replayed": replay})
		default:
			failure(w, 405, "method_not_allowed")
		}
		return true
	}
	parts := strings.Split(strings.TrimPrefix(path, publicationHoldersPath+"/"), "/")
	if len(parts) != 2 || parts[0] == "" || parts[1] != "revoke" {
		failure(w, 404, "not_found")
		return true
	}
	if r.Method != http.MethodPost {
		failure(w, 405, "method_not_allowed")
		return true
	}
	var in struct{}
	if !decode(w, r, &in) {
		return true
	}
	v, replay, e := h.machines.RevokePublicationCredentialHolder(r.Context(), actor, parts[0])
	if e != nil {
		publicationHolderError(w, e)
		return true
	}
	writeJSON(w, 200, map[string]any{"holder": v, "replayed": replay})
	return true
}

// publicationHolderError answers a typed holder refusal as 409 with its
// reason; everything else as machineError.
func publicationHolderError(w http.ResponseWriter, err error) {
	var refusal *machines.PublicationHolderRefusal
	if errors.As(err, &refusal) {
		failure(w, 409, refusal.Reason)
		return
	}
	machineError(w, err)
}
