package httpapi

import (
	"context"
	"errors"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/telemetry"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// annotateMachine records the admitted operation for request log correlation.
func annotateMachine(ctx context.Context, m machines.Machine, opType string) {
	op := m.CurrentOperationID
	if op == "" {
		op = m.OperationID
	}
	telemetry.Annotate(ctx, telemetry.Correlation{Operation: op, Machine: m.ID, Node: m.NodeID, Generation: m.Generation}, opType)
}

func annotateDeletion(ctx context.Context, d machines.Deletion, opType string) {
	telemetry.Annotate(ctx, telemetry.Correlation{Operation: d.OperationID, Machine: d.MachineID, Node: d.NodeID}, opType)
}

func (h *Handler) machineAdmissionRequest(w http.ResponseWriter, r *http.Request, actor string) bool {
	path := r.URL.Path
	adminCapacity := strings.HasPrefix(path, "/v1/node-capacities/")
	adminQuota := strings.HasPrefix(path, "/v1/project-quotas/")
	template := path == "/v1/machine-templates"
	parts := strings.Split(strings.TrimPrefix(path, "/v1/projects/"), "/")
	projectDelete := strings.HasPrefix(path, "/v1/projects/") && len(parts) == 4 && parts[0] != "" && parts[1] == "machines" && parts[2] != "" && parts[3] == "delete"
	projectStart := strings.HasPrefix(path, "/v1/projects/") && len(parts) == 4 && parts[0] != "" && parts[1] == "machines" && parts[2] != "" && parts[3] == "start"
	projectStop := strings.HasPrefix(path, "/v1/projects/") && len(parts) == 4 && parts[0] != "" && parts[1] == "machines" && parts[2] != "" && parts[3] == "stop"
	projectTemplates := strings.HasPrefix(path, "/v1/projects/") && len(parts) == 2 && parts[0] != "" && parts[1] == "machine-templates"
	projectMachines := strings.HasPrefix(path, "/v1/projects/") && len(parts) == 2 && parts[0] != "" && parts[1] == "machines"
	if !adminCapacity && !adminQuota && !template && !projectMachines && !projectDelete && !projectStop && !projectStart && !projectTemplates {
		return false
	}
	if h.machines == nil {
		failure(w, 404, "not_found")
		return true
	}
	switch {
	case projectTemplates && r.Method == http.MethodGet:
		result, e := h.machines.DiscoverTemplates(r.Context(), actor, parts[0])
		if e != nil {
			machineError(w, e)
			return true
		}
		writeJSON(w, 200, result)

	case projectStart && r.Method == http.MethodPost:
		var input struct {
			Key string `json:"key"`
		}
		if !decode(w, r, &input) {
			return true
		}
		m, replayed, e := h.machines.Start(r.Context(), actor, parts[0], parts[2], input.Key)
		if e != nil {
			machineError(w, e)
			return true
		}
		annotateMachine(r.Context(), m, "machine.start")
		writeJSON(w, 202, map[string]any{"machine": m, "replayed": replayed})
	case projectStop && r.Method == http.MethodPost:
		var input struct {
			Key string `json:"key"`
		}
		if !decode(w, r, &input) {
			return true
		}
		d, replayed, e := h.machines.Stop(r.Context(), actor, parts[0], parts[2], input.Key)
		if e != nil {
			machineError(w, e)
			return true
		}
		annotateDeletion(r.Context(), d, "machine.stop")
		writeJSON(w, 202, map[string]any{"stop": d, "replayed": replayed})
	case projectDelete && r.Method == http.MethodPost:
		var input struct {
			Key string `json:"key"`
		}
		if !decode(w, r, &input) {
			return true
		}
		d, replayed, e := h.machines.Delete(r.Context(), actor, parts[0], parts[2], input.Key)
		if e != nil {
			machineError(w, e)
			return true
		}
		annotateDeletion(r.Context(), d, "machine.delete")
		writeJSON(w, 202, map[string]any{"deletion": d, "replayed": replayed})
	case adminCapacity && r.Method == http.MethodPost:
		id := strings.TrimPrefix(path, "/v1/node-capacities/")
		if id == "" || strings.Contains(id, "/") {
			failure(w, 404, "not_found")
			return true
		}
		var input machines.Capacity
		if !decode(w, r, &input) {
			return true
		}
		if err := h.machines.ConfigureCapacity(r.Context(), actor, id, input); err != nil {
			machineError(w, err)
			return true
		}
		w.WriteHeader(204)
	case adminQuota && r.Method == http.MethodPost:
		id := strings.TrimPrefix(path, "/v1/project-quotas/")
		if id == "" || strings.Contains(id, "/") {
			failure(w, 404, "not_found")
			return true
		}
		var input machines.Quota
		if !decode(w, r, &input) {
			return true
		}
		if err := h.machines.ConfigureQuota(r.Context(), actor, id, input); err != nil {
			machineError(w, err)
			return true
		}
		w.WriteHeader(204)
	case template && r.Method == http.MethodPost:
		var input struct {
			Key  string                `json:"key"`
			Spec machines.TemplateSpec `json:"spec"`
		}
		if !decode(w, r, &input) {
			return true
		}
		t, replayed, err := h.machines.RegisterTemplate(r.Context(), actor, input.Key, input.Spec)
		if err != nil {
			machineError(w, err)
			return true
		}
		writeJSON(w, 200, map[string]any{"template": t, "replayed": replayed})
	case projectMachines && r.Method == http.MethodPost:
		var input struct {
			Key        string `json:"key"`
			TemplateID string `json:"template_id"`
		}
		if !decode(w, r, &input) {
			return true
		}
		m, replayed, err := h.machines.Create(r.Context(), actor, parts[0], input.Key, input.TemplateID)
		if err != nil {
			machineError(w, err)
			return true
		}
		annotateMachine(r.Context(), m, "machine.create")
		writeJSON(w, 202, map[string]any{"machine": m, "replayed": replayed})
	case projectMachines && r.Method == http.MethodGet:
		q, ok := machinePageQuery(r.URL.RawQuery)
		if !ok {
			machineError(w, machines.ErrInvalid)
			return true
		}
		list, err := h.machines.ListPage(r.Context(), actor, parts[0], q)
		if err != nil {
			machineError(w, err)
			return true
		}
		writeJSON(w, 200, list)
	default:
		failure(w, 405, "method_not_allowed")
	}
	return true
}
func machineError(w http.ResponseWriter, err error) {
	// A typed reboot version refusal keeps its class's status and error code
	// and adds the reason (multi-generation reboot contract §7 step 2). Every
	// other error, and every v1/v2 reboot response, is unchanged.
	var version *machines.RebootVersionRefusal
	if errors.As(err, &version) {
		switch {
		case errors.Is(err, machines.ErrInvalid):
			writeJSON(w, 400, map[string]string{"error": "invalid_request", "reason": version.Reason})
			return
		case errors.Is(err, machines.ErrConflict):
			writeJSON(w, 409, map[string]string{"error": "conflict", "reason": version.Reason})
			return
		}
	}
	// A typed transition refusal (G18 cancellation, or a canceled command at
	// the node launch endpoints) adds its reason to the unchanged class.
	var transition *machines.TransitionRefusal
	if errors.As(err, &transition) {
		switch {
		case errors.Is(err, machines.ErrInvalid):
			writeJSON(w, 400, map[string]string{"error": "invalid_request", "reason": transition.Reason})
			return
		case errors.Is(err, machines.ErrConflict):
			writeJSON(w, 409, map[string]string{"error": "conflict", "reason": transition.Reason})
			return
		}
	}
	// CKP-22: a RAM-checkpoint resume refused on an unsanctioned host stack
	// keeps the conflict class and names the reason (host_stack_changed or
	// host_stack_unverified).
	var stack *machines.HostStackRefusal
	if errors.As(err, &stack) {
		writeJSON(w, 409, map[string]string{"error": "conflict", "reason": stack.Reason})
		return
	}
	// CKP-102: a cold recovery refused because the node left the
	// checkpoint's host boot keeps the conflict class and names the reason.
	var cold *machines.CheckpointColdRefusal
	if errors.As(err, &cold) {
		writeJSON(w, 409, map[string]string{"error": "conflict", "reason": cold.Reason})
		return
	}
	// CKP-105 follow-up S4: a suspend abort refused because it is disabled,
	// the node agent cannot deliver it or the observation expired keeps the
	// conflict class and names the reason.
	var suspendAbort *machines.SuspendAbortRefusal
	if errors.As(err, &suspendAbort) {
		writeJSON(w, 409, map[string]string{"error": "conflict", "reason": suspendAbort.Reason})
		return
	}
	// R8 drill 2 (D6): a maintenance transition refused on a node without a
	// capacity row keeps the conflict class and names the reason
	// (node_capacity_unset).
	var maintenance *machines.NodeMaintenanceRefusal
	if errors.As(err, &maintenance) {
		writeJSON(w, 409, map[string]string{"error": "conflict", "reason": maintenance.Reason})
		return
	}
	switch {
	case errors.Is(err, machines.ErrExecJobActive):
		writeJSON(w, 409, map[string]any{"error": "exec_job_active", "retryable": true})
	case errors.Is(err, machines.ErrExecRetirementPending):
		writeJSON(w, 409, map[string]any{"error": "exec_retirement_pending", "admission_status": "not_admitted", "retryable": true})
	case errors.Is(err, machines.ErrInvalid):
		failure(w, 400, "invalid_request")
	case errors.Is(err, machines.ErrRawAndroidAccess):
		failure(w, 403, "raw_android_access_not_offered")
	case errors.Is(err, machines.ErrPlatformOperatorRequired):
		// CKP-105 S5b (owner decision Q6): a project writer asked for an
		// action only the platform operator may admit.
		failure(w, 403, "platform_operator_required")
	case errors.Is(err, machines.ErrUnauthorized):
		failure(w, 403, "unauthorized")
	case errors.Is(err, machines.ErrConflict):
		failure(w, 409, "conflict")
	case errors.Is(err, machines.ErrQuotaExceeded):
		failure(w, 409, "quota_exceeded")
	case errors.Is(err, machines.ErrSnapshotInitramfsRequired):
		writeJSON(w, 409, map[string]string{"error": "no_capacity", "reason": "snapshot_initramfs_required"})
	case errors.Is(err, machines.ErrNoCapacity):
		failure(w, 409, "no_capacity")
	default:
		failure(w, 503, "temporarily_unavailable")
	}
}

func machineInventoryQuery(r *http.Request) bool {
	parts := strings.Split(r.URL.Path, "/")
	_, ok := machinePageQuery(r.URL.RawQuery)
	return ok && r.Method == http.MethodGet && len(parts) == 5 && parts[0] == "" && parts[1] == "v1" && parts[2] == "projects" && parts[3] != "" && parts[4] == "machines" && r.URL.RawQuery != "" && !r.URL.ForceQuery
}

func machinePageQuery(raw string) (machines.InventoryQuery, bool) {
	q := machines.InventoryQuery{View: "all", Limit: machines.MaxMachinePage}
	if raw == "" {
		return q, true
	}
	if len(raw) > 256 {
		return q, false
	}
	values, err := url.ParseQuery(raw)
	if err != nil || len(values) == 0 {
		return q, false
	}
	for key, v := range values {
		if len(v) != 1 || v[0] == "" {
			return q, false
		}
		switch key {
		case "limit":
			q.Limit, err = strconv.Atoi(v[0])
			if err != nil || strconv.Itoa(q.Limit) != v[0] {
				return q, false
			}
		case "view":
			q.View = v[0]
		case "after":
			q.After = v[0]
		case "id":
			if len(values) != 1 {
				return q, false
			}
			q.ID = v[0]
			q.Limit = 1
		default:
			return q, false
		}
	}
	return q, q.Valid()
}
