package httpapi

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"github.com/ccycv/agents-cloud/internal/machines"
)

// rebootBodyLimit is the repository-wide request body ceiling. The gateway
// already enforces it, so a registration whose canonical graph approaches
// hostruntime.MaxRebootContractBytes is refused at ingress and stays held.
const rebootBodyLimit = 8 << 20

// rebootCollectionBodyLimit bounds the project collection and administrator
// repair requests, which carry only identifiers, never a graph or receipt.
const rebootCollectionBodyLimit = 16 << 10

func decodeReboot(w http.ResponseWriter, r *http.Request, out any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, rebootBodyLimit)
	return decodeRebootBody(w, r.Body, out)
}

func decodeRebootCollection(w http.ResponseWriter, r *http.Request, out any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, rebootCollectionBodyLimit)
	return decodeRebootBody(w, r.Body, out)
}

func decodeRebootBody(w http.ResponseWriter, body io.Reader, out any) bool {
	d := json.NewDecoder(body)
	d.DisallowUnknownFields()
	if d.Decode(out) != nil || d.Decode(&struct{}{}) != io.EOF {
		failure(w, 400, "invalid_request")
		return false
	}
	return true
}
func (h *Handler) rebootRequest(w http.ResponseWriter, r *http.Request, actor string) bool {
	admin := r.URL.Path == "/v1/recovery/roots"
	repair := r.URL.Path == "/v1/recovery/collections/repair"
	p := strings.Split(strings.TrimPrefix(r.URL.Path, "/v1/projects/"), "/")
	retire := strings.HasPrefix(r.URL.Path, "/v1/projects/") && len(p) == 4 && p[1] == "machines" && p[3] == "reboot-retire"
	collect := strings.HasPrefix(r.URL.Path, "/v1/projects/") && len(p) == 4 && p[1] == "machines" && p[3] == "reboot-collect"
	if !admin && !retire && !repair && !collect {
		return false
	}
	w.Header().Set("Cache-Control", "no-store")
	if h.machines == nil {
		failure(w, 404, "not_found")
		return true
	}
	if r.Method != http.MethodPost {
		failure(w, 405, "method_not_allowed")
		return true
	}
	if admin {
		var in machines.RebootRegistration
		if !decodeReboot(w, r, &in) {
			return true
		}
		if e := h.machines.RegisterRebootRoot(r.Context(), actor, in); e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]string{"registration_id": in.Registration.RegistrationID, "registration_sha256": in.Registration.SHA256(), "state": "awaiting_node_confirmation"})
		}
		return true
	}
	if repair {
		var in struct {
			OperationID string `json:"operation_id"`
			Generation  int    `json:"generation"`
		}
		if !decodeRebootCollection(w, r, &in) {
			return true
		}
		out, e := h.machines.AdmitRebootCollectionRepair(r.Context(), actor, in.OperationID, in.Generation)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, out)
		}
		return true
	}
	if collect {
		var in struct {
			RegistrationID string `json:"registration_id"`
			Key            string `json:"key"`
			Acknowledged   bool   `json:"storage_loss_acknowledged"`
		}
		if !decodeRebootCollection(w, r, &in) {
			return true
		}
		c, e := h.machines.AdmitRebootCollection(r.Context(), actor, p[0], p[2], in.RegistrationID, in.Key, in.Acknowledged)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, c)
		}
		return true
	}
	var in struct {
		RegistrationID string `json:"registration_id"`
		Key            string `json:"key"`
		Acknowledged   bool   `json:"process_state_loss_acknowledged"`
	}
	if !decodeReboot(w, r, &in) {
		return true
	}
	c, e := h.machines.AdmitRebootRetirement(r.Context(), actor, p[0], p[2], in.RegistrationID, in.Key, in.Acknowledged)
	if e != nil {
		machineError(w, e)
	} else {
		writeJSON(w, 200, c)
	}
	return true
}
func isNodeRebootRoute(path string) bool {
	return path == "/v1/nodes/recovery/prepare-authorize" || path == "/v1/nodes/recovery/prepared-authorize" || path == "/v1/nodes/recovery/receipt" || path == "/v1/nodes/recovery/confirm" || path == "/v1/nodes/recovery/authorize" || path == "/v1/nodes/recovery/complete" || path == "/v1/nodes/recovery/collection/authorize" || path == "/v1/nodes/recovery/collection/complete" || path == "/v1/nodes/recovery/collection/receipt"
}
func (h *Handler) nodeRebootRequest(w http.ResponseWriter, r *http.Request) bool {
	if !isNodeRebootRoute(r.URL.Path) {
		return false
	}
	if h.machines == nil {
		failure(w, 404, "not_found")
		return true
	}
	leaf := r.TLS.PeerCertificates[0]
	switch r.URL.Path {
	case "/v1/nodes/recovery/confirm":
		var in struct {
			RegistrationID string                            `json:"registration_id"`
			SHA256         string                            `json:"registration_sha256"`
			Current        hostruntime.GenerationObservation `json:"current_generation"`
		}
		if !decodeReboot(w, r, &in) {
			return true
		}
		if e := h.machines.ConfirmRebootRoot(r.Context(), leaf, in.RegistrationID, in.SHA256, in.Current); e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]string{"state": "node_confirmed"})
		}
	case "/v1/nodes/recovery/receipt":
		w.Header().Set("Cache-Control", "no-store")
		var in struct {
			OperationID string `json:"operation_id"`
		}
		if !decodeReboot(w, r, &in) {
			return true
		}
		out, e := h.machines.RebootRetirementReceipt(r.Context(), leaf, in.OperationID)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, out)
		}
	case "/v1/nodes/recovery/prepared-authorize":
		var in hostruntime.RebootPreparation
		if !decodeReboot(w, r, &in) {
			return true
		}
		out, e := h.machines.AuthorizePreparedReboot(r.Context(), leaf, in)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, out)
		}
	case "/v1/nodes/recovery/authorize", "/v1/nodes/recovery/prepare-authorize":
		var in struct {
			OperationID string `json:"operation_id"`
		}
		if !decodeReboot(w, r, &in) {
			return true
		}
		var out hostruntime.RebootRetirementExecution
		var e error
		if r.URL.Path == "/v1/nodes/recovery/prepare-authorize" {
			out, e = h.machines.AuthorizeRebootPreparation(r.Context(), leaf, in.OperationID)
		} else {
			out, e = h.machines.AuthorizeRebootRetirement(r.Context(), leaf, in.OperationID)
		}
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, out)
		}
	case "/v1/nodes/recovery/collection/authorize":
		var in struct {
			OperationID string                            `json:"operation_id"`
			Current     hostruntime.GenerationObservation `json:"current_generation"`
		}
		if !decodeReboot(w, r, &in) {
			return true
		}
		out, e := h.machines.AuthorizeRebootCollection(r.Context(), leaf, in.OperationID, in.Current)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, out)
		}
	case "/v1/nodes/recovery/collection/complete":
		var in struct {
			OperationID string                             `json:"operation_id"`
			Result      hostruntime.RebootCollectionResult `json:"result"`
		}
		if !decodeReboot(w, r, &in) {
			return true
		}
		if e := h.machines.CompleteRebootCollection(r.Context(), leaf, in.OperationID, in.Result); e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]string{"state": "storage_collected_holds_released"})
		}
	case "/v1/nodes/recovery/collection/receipt":
		w.Header().Set("Cache-Control", "no-store")
		var in struct {
			OperationID string `json:"operation_id"`
		}
		if !decodeReboot(w, r, &in) {
			return true
		}
		out, e := h.machines.RebootCollectionReceipt(r.Context(), leaf, in.OperationID)
		if e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, out)
		}
	case "/v1/nodes/recovery/complete":
		var in struct {
			OperationID string                             `json:"operation_id"`
			Result      hostruntime.RebootRetirementResult `json:"result"`
		}
		if !decodeReboot(w, r, &in) {
			return true
		}
		if e := h.machines.CompleteRebootRetirement(r.Context(), leaf, in.OperationID, in.Result); e != nil {
			machineError(w, e)
		} else {
			writeJSON(w, 200, map[string]string{"state": "compute_retired_storage_held"})
		}
	}
	return true
}
