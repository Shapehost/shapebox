package httpapi

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"github.com/shapehost/shapebox/internal/guestexec"
	"github.com/shapehost/shapebox/internal/machines"
)

// Exec uses a private bounded payload envelope; generic lifecycle/event body
// limits stay unchanged and no command data is sent through the operation feed.
func decodeExec(w http.ResponseWriter, r *http.Request, value any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 65536)
	defer r.Body.Close()
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if d.Decode(value) != nil || d.Decode(&struct{}{}) != io.EOF {
		failure(w, 400, "invalid_request")
		return false
	}
	return true
}
func (h *Handler) guestExecRequest(w http.ResponseWriter, r *http.Request, actor string) bool {
	if !strings.HasPrefix(r.URL.Path, "/v1/projects/") {
		return false
	}
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/v1/projects/"), "/")
	if (len(parts) != 4 && len(parts) != 5) || parts[0] == "" || parts[1] != "machines" || parts[2] == "" || parts[3] != "exec" {
		return false
	}
	w.Header().Set("Cache-Control", "no-store")
	if h.machines == nil {
		failure(w, 404, "not_found")
		return true
	}
	if len(parts) == 4 && r.Method == http.MethodPost {
		var in struct {
			Key string `json:"key"`
			machines.ExecInput
		}
		if !decodeExec(w, r, &in) {
			return true
		}
		record, replayed, err := h.machines.AdmitExec(r.Context(), actor, parts[0], parts[2], in.Key, in.ExecInput)
		if err != nil {
			machineError(w, err)
			return true
		}
		writeJSON(w, 202, map[string]any{"exec": record, "replayed": replayed})
		return true
	}
	if len(parts) == 5 && parts[4] != "" && r.Method == http.MethodGet {
		record, err := h.machines.GetExec(r.Context(), actor, parts[0], parts[2], parts[4])
		if err != nil {
			machineError(w, err)
			return true
		}
		writeJSON(w, 200, record)
		return true
	}
	failure(w, 405, "method_not_allowed")
	return true
}

func isNodeExecRoute(path string) bool {
	return path == "/v1/nodes/exec/retirement-next" || path == "/v1/nodes/exec/retirement-authorize" || path == "/v1/nodes/exec/retirement-complete" || path == "/v1/nodes/exec/retirement-ack" || path == "/v1/nodes/exec/next" || path == "/v1/nodes/exec/authorize" || path == "/v1/nodes/exec/complete"
}

// Called only after machineRequest checks JSON, forbidden browser credentials,
// and a verified TLS certificate. Store methods recheck current DB authority.
func (h *Handler) nodeExecRequest(w http.ResponseWriter, r *http.Request) bool {
	if !isNodeExecRoute(r.URL.Path) {
		return false
	}
	w.Header().Set("Cache-Control", "no-store")
	if h.machines == nil {
		failure(w, 404, "not_found")
		return true
	}
	leaf := r.TLS.PeerCertificates[0]
	switch r.URL.Path {
	case "/v1/nodes/exec/retirement-next":
		var in struct{}
		if !decodeExec(w, r, &in) {
			return true
		}
		result, err := h.machines.NextExecRetirement(r.Context(), leaf)
		if err != nil {
			machineError(w, err)
			return true
		}
		writeJSON(w, 200, map[string]any{"retirement": result})
	case "/v1/nodes/exec/retirement-authorize", "/v1/nodes/exec/retirement-complete", "/v1/nodes/exec/retirement-ack":
		var in struct {
			Command guestexec.RetirementCommand  `json:"command"`
			Receipt *guestexec.RetirementReceipt `json:"receipt,omitempty"`
		}
		if !decodeExec(w, r, &in) {
			return true
		}
		if r.URL.Path == "/v1/nodes/exec/retirement-authorize" {
			result, err := h.machines.AuthorizeExecRetirement(r.Context(), leaf, in.Command)
			if err != nil {
				machineError(w, err)
				return true
			}
			writeJSON(w, 200, result)
		} else if r.URL.Path == "/v1/nodes/exec/retirement-complete" {
			if in.Receipt == nil {
				failure(w, 400, "invalid_request")
				return true
			}
			result, err := h.machines.CompleteExecRetirement(r.Context(), leaf, in.Command, *in.Receipt)
			if err != nil {
				machineError(w, err)
				return true
			}
			writeJSON(w, 200, result)
		} else {
			result, err := h.machines.AckExecRetirement(r.Context(), leaf, in.Command)
			if err != nil {
				machineError(w, err)
				return true
			}
			writeJSON(w, 200, result)
		}
	case "/v1/nodes/exec/next":
		var in struct{}
		if !decodeExec(w, r, &in) {
			return true
		}
		command, err := h.machines.NextExec(r.Context(), leaf)
		if err != nil {
			machineError(w, err)
			return true
		}
		writeJSON(w, 200, map[string]any{"command": command})
	case "/v1/nodes/exec/authorize":
		var in struct {
			ExecID        string `json:"exec_id"`
			CommandSHA256 string `json:"command_sha256"`
		}
		if !decodeExec(w, r, &in) {
			return true
		}
		grant, err := h.machines.AuthorizeExec(r.Context(), leaf, in.ExecID, in.CommandSHA256)
		if err != nil {
			machineError(w, err)
			return true
		}
		writeJSON(w, 200, grant)
	case "/v1/nodes/exec/complete":
		var in struct {
			Command guestexec.Command `json:"command"`
			Result  guestexec.Result  `json:"result"`
		}
		if !decodeExec(w, r, &in) {
			return true
		}
		receipt, err := h.machines.CompleteExec(r.Context(), leaf, in.Command, in.Result)
		if err != nil {
			machineError(w, err)
			return true
		}
		writeJSON(w, 200, receipt)
	}
	return true
}
