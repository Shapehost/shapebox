package httpapi

import (
	"net/http"
	"strings"
)

// checkpointDamagePrefix is the platform operator's read of a machine's
// recorded checkpoint damage diagnoses (CKP-10 slice S1,
// docs/design/checkpoint-damaged-recovery.md §2.1 and §5.3).
const checkpointDamagePrefix = "/v1/recovery/checkpoint-damage/"

// checkpointDamageRequest serves GET /v1/recovery/checkpoint-damage/{machine}.
// Platform administrators only; the store rechecks the authority. The answer
// holds object identities and errno classes, which tenants never see.
func (h *Handler) checkpointDamageRequest(w http.ResponseWriter, r *http.Request, actor string) bool {
	if !strings.HasPrefix(r.URL.Path, checkpointDamagePrefix) {
		return false
	}
	w.Header().Set("Cache-Control", "no-store")
	machine := strings.TrimPrefix(r.URL.Path, checkpointDamagePrefix)
	if machine == "" || strings.Contains(machine, "/") || h.machines == nil {
		failure(w, 404, "not_found")
		return true
	}
	if r.Method != http.MethodGet {
		failure(w, 405, "method_not_allowed")
		return true
	}
	report, e := h.machines.CheckpointDamageDiagnoses(r.Context(), actor, machine)
	if e != nil {
		machineError(w, e)
		return true
	}
	writeJSON(w, 200, report)
	return true
}
