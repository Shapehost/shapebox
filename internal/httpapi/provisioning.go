package httpapi

import (
	"log/slog"
	"net/http"
	"strings"

	"github.com/shapehost/shapebox/internal/auth"
)

// Called only after the common origin, session, and CSRF gates. The service
// independently locks and rechecks current administrator authority on every call.
func (h *Handler) provisioningRequest(w http.ResponseWriter, r *http.Request, token, principalID string) bool {
	if !strings.HasPrefix(r.URL.Path, "/v1/admin/") {
		return false
	}
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/v1/admin/"), "/")
	kind, project, action := "", "", ""
	if len(parts) == 1 && (parts[0] == "users" || parts[0] == "projects") {
		kind = parts[0]
		if kind == "users" {
			action = "user.create"
		} else {
			action = "project.create"
		}
	}
	if len(parts) == 3 && parts[0] == "users" && parts[2] == "disable" {
		action = "user.disable"
	}
	if len(parts) == 3 && parts[0] == "projects" && parts[2] == "members" {
		kind = "members"
		project = parts[1]
	}
	if len(parts) == 4 && parts[0] == "projects" && parts[2] == "members" {
		action = "member.set"
	}
	if len(parts) == 5 && parts[0] == "projects" && parts[2] == "members" && parts[4] == "remove" {
		action = "member.remove"
	}
	if r.Method == http.MethodGet && kind != "" {
		result, e := h.service.AdminInventory(r.Context(), token, kind, project)
		if e != nil {
			authError(w, e)
		} else {
			writeJSON(w, 200, result)
		}
		return true
	}
	if r.Method != http.MethodPost || action == "" {
		failure(w, 404, "not_found")
		return true
	}
	var input struct {
		Key      string             `json:"key"`
		Spec     auth.ProvisionSpec `json:"spec"`
		Password string             `json:"password,omitempty"`
	}
	if !decode(w, r, &input) {
		return true
	}
	if action == "member.set" || action == "member.remove" || action == "user.disable" {
		if input.Spec.ProjectID != "" || input.Spec.UserID != "" {
			failure(w, 400, "invalid_request")
			return true
		}
		if action == "user.disable" {
			input.Spec.UserID = parts[1]
		} else {
			input.Spec.ProjectID = parts[1]
			input.Spec.UserID = parts[3]
		}
	}
	result, e := h.service.Provision(r.Context(), token, input.Key, action, input.Spec, input.Password)
	if e != nil {
		authError(w, e)
	} else {
		if action == "user.disable" {
			// Sessions were revoked in the transaction; drop the request-limit
			// cache entries too, as password change does.
			h.forgetUserSessions(result.UserID)
			slog.Info("account_administration", "action", "user.disable", "outcome", "committed", "receipt", result.ID, "user", result.UserID, "actor", principalID)
		}
		writeJSON(w, 200, result)
	}
	return true
}
