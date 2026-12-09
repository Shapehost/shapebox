package httpapi

import (
	"errors"
	"net/http"
	"strings"

	"github.com/shapehost/shapebox/internal/guestexecjob"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/telemetry"
)

// Long-running guest exec jobs:
//
//	POST /v1/projects/{project}/machines/{machine}/exec-jobs           start
//	GET  /v1/projects/{project}/machines/{machine}/exec-jobs/{id}      status
//	POST /v1/projects/{project}/machines/{machine}/exec-jobs/{id}/cancel
//
// Bodies use the private bounded exec envelope (decodeExec: 64 KiB, strict).
// Authority is identical to the bounded exec: project write membership; an
// unknown or foreign project, machine or job answers 403 like a non-member.
// Requests are charged by the general request limiter before any database
// work, like every browser route.
func (h *Handler) guestExecJobRequest(w http.ResponseWriter, r *http.Request, actor string) bool {
	if !strings.HasPrefix(r.URL.Path, "/v1/projects/") {
		return false
	}
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/v1/projects/"), "/")
	if len(parts) < 4 || len(parts) > 6 || parts[0] == "" || parts[1] != "machines" || parts[2] == "" || parts[3] != "exec-jobs" {
		return false
	}
	w.Header().Set("Cache-Control", "no-store")
	if h.machines == nil {
		failure(w, 404, "not_found")
		return true
	}
	project, machine := parts[0], parts[2]
	switch {
	case len(parts) == 4 && r.Method == http.MethodPost:
		var in struct {
			Key string `json:"key"`
			machines.ExecJobInput
		}
		if !decodeExec(w, r, &in) {
			return true
		}
		record, replayed, err := h.machines.AdmitExecJob(r.Context(), actor, project, machine, in.Key, in.ExecJobInput)
		if err != nil {
			execJobError(w, err)
			return true
		}
		telemetry.Annotate(r.Context(), telemetry.Correlation{Operation: record.ID, Machine: record.MachineID}, "exec_job.start")
		writeJSON(w, 202, map[string]any{"job": record, "replayed": replayed})
	case len(parts) == 5 && parts[4] != "" && r.Method == http.MethodGet:
		record, err := h.machines.GetExecJob(r.Context(), actor, project, machine, parts[4])
		if err != nil {
			execJobError(w, err)
			return true
		}
		telemetry.Annotate(r.Context(), telemetry.Correlation{Operation: record.ID, Machine: record.MachineID}, "exec_job.status")
		writeJSON(w, 200, record)
	case len(parts) == 6 && parts[4] != "" && parts[5] == "cancel" && r.Method == http.MethodPost:
		var in struct{}
		if !decodeExec(w, r, &in) {
			return true
		}
		record, err := h.machines.CancelExecJob(r.Context(), actor, project, machine, parts[4])
		if err != nil {
			execJobError(w, err)
			return true
		}
		telemetry.Annotate(r.Context(), telemetry.Correlation{Operation: record.ID, Machine: record.MachineID}, "exec_job.cancel")
		writeJSON(w, 202, record)
	case len(parts) == 4 || (len(parts) == 5 && parts[4] != "") || (len(parts) == 6 && parts[4] != "" && parts[5] == "cancel"):
		failure(w, 405, "method_not_allowed")
	default:
		failure(w, 404, "not_found")
	}
	return true
}

func execJobError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, machines.ErrExecJobLimit):
		writeJSON(w, 409, map[string]any{"error": "exec_job_limit", "retryable": true})
	default:
		machineError(w, err)
	}
}

func isNodeExecJobRoute(path string) bool {
	return path == "/v1/nodes/exec-jobs/next" || path == "/v1/nodes/exec-jobs/authorize" || path == "/v1/nodes/exec-jobs/report"
}

// Called only after machineRequest checks JSON, forbidden browser credentials,
// a verified TLS certificate and the node request bucket. Store methods
// recheck current database authority.
func (h *Handler) nodeExecJobRequest(w http.ResponseWriter, r *http.Request) bool {
	if !isNodeExecJobRoute(r.URL.Path) {
		return false
	}
	w.Header().Set("Cache-Control", "no-store")
	if h.machines == nil {
		failure(w, 404, "not_found")
		return true
	}
	leaf := r.TLS.PeerCertificates[0]
	switch r.URL.Path {
	case "/v1/nodes/exec-jobs/next":
		var in struct{}
		if !decodeExec(w, r, &in) {
			return true
		}
		jobs, err := h.machines.NextExecJobs(r.Context(), leaf)
		if err != nil {
			machineError(w, err)
			return true
		}
		writeJSON(w, 200, map[string]any{"jobs": jobs})
	case "/v1/nodes/exec-jobs/authorize":
		var in struct {
			JobID         string `json:"job_id"`
			CommandSHA256 string `json:"command_sha256"`
			Action        string `json:"action"`
		}
		if !decodeExec(w, r, &in) {
			return true
		}
		grant, err := h.machines.AuthorizeExecJob(r.Context(), leaf, in.JobID, in.CommandSHA256, in.Action)
		if err != nil {
			machineError(w, err)
			return true
		}
		telemetry.Annotate(r.Context(), telemetry.Correlation{Operation: in.JobID}, "exec_job.authorize_"+in.Action)
		writeJSON(w, 200, grant)
	case "/v1/nodes/exec-jobs/report":
		var in struct {
			JobID         string                   `json:"job_id"`
			CommandSHA256 string                   `json:"command_sha256"`
			Observation   guestexecjob.Observation `json:"observation"`
		}
		if !decodeExec(w, r, &in) {
			return true
		}
		result, err := h.machines.ReportExecJob(r.Context(), leaf, in.JobID, in.CommandSHA256, in.Observation)
		if err != nil {
			machineError(w, err)
			return true
		}
		telemetry.Annotate(r.Context(), telemetry.Correlation{Operation: in.JobID}, "exec_job.report")
		writeJSON(w, 200, result)
	}
	return true
}
