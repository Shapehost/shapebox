package httpapi

import (
	"log/slog"
	"net/http"
	"strings"

	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/authpolicy"
)

// sensitiveAdminPrefixes are the platform-administrator browser route
// families (authzAdmin in the authorization matrix). Node mTLS and redeem
// routes under the same prefixes are dispatched before session handling and
// never reach the step-up gate.
var sensitiveAdminPrefixes = []string{
	"/v1/admin/",
	"/v1/checkpoint-transition-policies",
	"/v1/publication-quotas/",
	"/v1/node-capacities/",
	"/v1/project-quotas/",
	"/v1/machine-templates",
	"/v1/node-artifact-policies",
	"/v1/node-ca-rotation",
	"/v1/publication-credential-holders",
	"/v1/node-enrollments",
	"/v1/nodes",
	"/v1/recovery/",
}

// sensitiveProjectActions are the last path segments of project-scoped
// mutations that delete or discard state, or that need platform-administrator
// authority on a member's project (AdminMember in the authorization matrix).
var sensitiveProjectActions = map[string]bool{
	"delete": true, "delete-revoke": true, "checkpoint-delete": true,
	"checkpoint-transition-prepare": true, "checkpoint-transition-cleanup": true, "checkpoint-transition-ambiguous": true,
	"checkpoint-transition-cancel": true, "checkpoint-transition-terminal": true, "checkpoint-transition-repair": true,
	"checkpoint-transition-no-delivery": true, "checkpoint-transition-disposal": true, "checkpoint-transition-ambiguous-disposal": true,
	"checkpoint-transition-predecessor-disposal": true, "transition-collect": true, "transition-ownership-observation": true,
	"checkpoint-resume-dispose": true, "checkpoint-resume-retire": true,
	"checkpoint-ordinary-resume-recover": true, "checkpoint-ordinary-resume-recovery-repair": true,
	"checkpoint-ordinary-resume-cleanup": true, "checkpoint-ordinary-resume-cleanup-repair": true,
	"checkpoint-ordinary-resume-dispose": true, "checkpoint-ordinary-resume-disposal-repair": true,
	"collection-reassign": true,
	// CKP-105 S5b: the platform operator's irreversible R4 residue disposal.
	"checkpoint-suspend-residue-dispose": true,
}

// sensitiveBrowserRoute classifies the session-authenticated mutations that
// max_auth_age step-up protects: every platform-administrator mutation
// (account and membership administration, node revoke, enrollment,
// certificate recovery, artifact policies, quotas, templates, recovery),
// every delete, AdminMember project actions and password change. Reads,
// logout and ordinary machine work are not sensitive. No browser route
// exports key material; local key operations need host authority.
func sensitiveBrowserRoute(method, path string) bool {
	switch method {
	case http.MethodDelete:
		return true
	case http.MethodPost:
	default:
		return false
	}
	if path == "/v1/account/password" {
		return true
	}
	for _, prefix := range sensitiveAdminPrefixes {
		if strings.HasPrefix(path, prefix) {
			return true
		}
	}
	if strings.HasPrefix(path, "/v1/projects/") {
		return sensitiveProjectActions[path[strings.LastIndexByte(path, '/')+1:]]
	}
	return false
}

// admitStepUp refuses a sensitive action when max_auth_age is configured and
// the session's authentication is older. The 401 makes the dashboard show
// sign-in; the new session (OIDC with max_age, or password) is fresh. Without
// a policy this is a no-op, and it never touches the database for routes
// that are not sensitive.
func (h *Handler) admitStepUp(w http.ResponseWriter, r *http.Request, principal auth.Principal) bool {
	maxAge := h.policy.MaxAuthAge()
	if maxAge <= 0 || !sensitiveBrowserRoute(r.Method, r.URL.Path) {
		return true
	}
	fresh, err := h.service.FreshSession(r.Context(), principal.SessionID, maxAge)
	if err != nil {
		authError(w, err)
		return false
	}
	if !fresh {
		logPolicyRefusal("sensitive_action", authpolicy.ReauthenticationRequired, principal.User.ID)
		failure(w, 401, string(authpolicy.ReauthenticationRequired))
		return false
	}
	return true
}

// logPolicyRefusal records a typed authentication_policy refusal. It never
// logs tokens, claim values, subjects or email addresses; user is the local
// account ID when one is already authenticated.
func logPolicyRefusal(stage string, reason authpolicy.Reason, user string) {
	attrs := []any{"stage", stage, "outcome", "refused", "reason", string(reason)}
	if user != "" {
		attrs = append(attrs, "user", user)
	}
	slog.Warn("authentication_policy", attrs...)
}
