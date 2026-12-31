package httpapi

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"regexp"
	"strings"

	"github.com/shapehost/shapebox/internal/auth"
)

var adminInventoryPath = regexp.MustCompile(`^/v1/admin/(users|projects|projects/[0-9a-f]{32}/members)$`)
var adminInventoryCursor = regexp.MustCompile(`^after=[0-9a-f]{32}$`)

// Check the wire spelling before decoding can normalize aliases or duplicates.
func adminInventoryQuery(r *http.Request) bool {
	return r.Method == http.MethodGet && !r.URL.ForceQuery && r.URL.RawPath == "" &&
		adminInventoryPath.MatchString(r.URL.Path) && adminInventoryCursor.MatchString(r.URL.RawQuery)
}

// Called only after the common origin, session, and CSRF gates. The service
// independently locks and rechecks current administrator authority on every call.
func (h *Handler) provisioningRequest(w http.ResponseWriter, r *http.Request, token, principalID string) bool {
	if !strings.HasPrefix(r.URL.Path, "/v1/admin/") {
		return false
	}
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/v1/admin/"), "/")
	if r.Method == http.MethodPost && len(parts) == 5 && parts[0] == "projects" && parts[2] == "members" && parts[4] == "receipt" {
		h.membershipReceipt(w, r, token, parts[1], parts[3])
		return true
	}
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
		result, e := h.service.AdminInventoryPage(r.Context(), token, kind, project, strings.TrimPrefix(r.URL.RawQuery, "after="))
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
	if action == "member.set" || action == "member.remove" {
		var raw json.RawMessage
		if !decode(w, r, &raw) {
			return true
		}
		var spec json.RawMessage
		fields := map[string]any{"expected_role": &input.Spec.ExpectedRole}
		if action == "member.set" {
			fields["role"] = &input.Spec.Role
		}
		if !membershipObject(raw, map[string]any{"key": &input.Key, "spec": &spec, "password": &input.Password}) ||
			!membershipObject(spec, fields) {
			failure(w, 400, "invalid_request")
			return true
		}
	} else if !decode(w, r, &input) {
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

// POST keeps request keys out of URLs and retains the administration gates.
// Keep this route separate from Provision, including on an unresolved lookup.
func (h *Handler) membershipReceipt(w http.ResponseWriter, r *http.Request, token, project, user string) {
	var raw, spec json.RawMessage
	if !decode(w, r, &raw) {
		return
	}
	var key, action string
	if !membershipObject(raw, map[string]any{"key": &key, "action": &action, "spec": &spec}) ||
		(action != "member.remove" && action != "member.set") {
		failure(w, 400, "invalid_request")
		return
	}
	p := auth.ProvisionSpec{ProjectID: project, UserID: user}
	fields := map[string]any{"expected_role": &p.ExpectedRole}
	if action == "member.set" {
		fields["role"] = &p.Role
	}
	if !membershipObject(spec, fields) {
		failure(w, 400, "invalid_request")
		return
	}
	receipt, err := h.service.MembershipReceipt(r.Context(), token, key, action, p)
	if err != nil {
		authError(w, err)
		return
	}
	writeJSON(w, 200, receipt)
}

// membershipObject consumes one already validated JSON value. Each literal
// field can appear only once, so a second spec or expected_role cannot replace
// the precondition. Membership inputs use only ASCII IDs, roles and empty passwords.
func membershipObject(raw json.RawMessage, fields map[string]any) bool {
	if bytes.ContainsRune(raw, '\\') {
		return false
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := d.Token(); err != nil || tok != json.Delim('{') {
		return false
	}
	for d.More() {
		tok, err := d.Token()
		key, ok := tok.(string)
		if err != nil || !ok || fields[key] == nil {
			return false
		}
		var value json.RawMessage
		if d.Decode(&value) != nil || string(value) == "null" || json.Unmarshal(value, fields[key]) != nil {
			return false
		}
		delete(fields, key)
	}
	return true
}
