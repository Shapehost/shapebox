package httpapi

import (
	"errors"
	"net/http"
	"net/url"

	"github.com/shapehost/shapebox/internal/machines"
)

// Publication credential holder routes (SNP-06/SNP-13 S1,
// docs/design/publication-credential-holders.md §3.1). Platform
// administrators only; every POST is CSRF-protected and step-up sensitive
// like the other administrator mutations. The records change no collector
// selection in this slice.
//
//	GET  /v1/publication-credential-holders[?node=ID][&rotation_due=true]
//	POST /v1/publication-credential-holders         {"node_id","role"[,"backend"]}
//	POST /v1/publication-credential-holders/revoke  {"holder_id"}
//	POST /v1/publication-credential-holders/rotated {"holder_id"} (S5)
//
// The rotation report (S5) is only here, for administrators: tenants never
// see other nodes' credential rows (coordinator decision, design §3.3).
const (
	publicationHoldersPath        = "/v1/publication-credential-holders"
	publicationHoldersRevokePath  = "/v1/publication-credential-holders/revoke"
	publicationHoldersRotatedPath = "/v1/publication-credential-holders/rotated"
)

// publicationHolderQuery reports whether r is the one holder route that
// accepts a query string (the listing's filters, parsed strictly by
// publicationHolderFilter).
func publicationHolderQuery(r *http.Request) bool {
	return r.Method == http.MethodGet && r.URL.Path == publicationHoldersPath && r.URL.RawQuery != "" && !r.URL.ForceQuery
}

// publicationHolderFilter parses the listing's query: at most one non-empty
// "node=ID" and at most one "rotation_due=true" (S5), nothing else.
func publicationHolderFilter(raw string) (node string, rotationDue bool, ok bool) {
	if raw == "" {
		return "", false, true
	}
	if len(raw) > 256 {
		return "", false, false
	}
	values, err := url.ParseQuery(raw)
	if err != nil || len(values) == 0 {
		return "", false, false
	}
	for key, v := range values {
		switch {
		case key == "node" && len(v) == 1 && v[0] != "":
			node = v[0]
		case key == "rotation_due" && len(v) == 1 && v[0] == "true":
			rotationDue = true
		default:
			return "", false, false
		}
	}
	return node, rotationDue, true
}

func (h *Handler) publicationHolderRequest(w http.ResponseWriter, r *http.Request, actor string) bool {
	path := r.URL.Path
	if path != publicationHoldersPath && path != publicationHoldersRevokePath && path != publicationHoldersRotatedPath {
		return false
	}
	if h.machines == nil {
		failure(w, 404, "not_found")
		return true
	}
	if path == publicationHoldersPath {
		switch r.Method {
		case http.MethodGet:
			node, rotationDue, ok := publicationHolderFilter(r.URL.RawQuery)
			if !ok {
				failure(w, 400, "invalid_request")
				return true
			}
			v, e := h.machines.ListPublicationCredentialHoldersFiltered(r.Context(), actor, node, rotationDue)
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
			// An unconfigured destination is refused by the store, after
			// the administrator check.
			var backend machines.PublicationBackend
			if in.Backend != nil {
				backend = *in.Backend
			} else if h.publicationBackend.Enabled {
				backend = h.publicationBackend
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
	if r.Method != http.MethodPost {
		failure(w, 405, "method_not_allowed")
		return true
	}
	var in struct {
		HolderID string `json:"holder_id"`
	}
	if !decode(w, r, &in) {
		return true
	}
	revoke := h.machines.RevokePublicationCredentialHolder
	if path == publicationHoldersRotatedPath {
		revoke = h.machines.MarkPublicationCredentialRotated
	}
	v, replay, e := revoke(r.Context(), actor, in.HolderID)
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
