package httpapi

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
)

// Reboot ingress bounds (CKP-19). Each equals the bound its senders enforce
// (hostruntime's reboot wire bounds, userclient), which
// TestRebootIngressMatchesWireBounds pins. A body over its bound is refused
// 413 request_too_large, before it is read when its declared length is over.

// rebootBodyLimit bounds the node reboot routes. Only the completions carry
// a contract artifact: a collection receipt, which
// hostruntime.MaxRebootCollectionResourceBytes sizes to fit with its envelope
// (hostruntime.MaxRebootCompletionBytes). The others carry identifiers and
// small observations.
const rebootBodyLimit = 8 << 20

// rebootRegistrationBodyLimit bounds the administrator registration: the
// canonical registration and graph, two contract artifacts of at most 8 MiB
// each (hostruntime.MaxRebootRegistrationBytes), plus
// hostruntime.MaxRebootEnvelopeBytes for an encoding that is not compact. The
// store refuses a canonical encoding over MaxRebootRegistrationBytes. It is the
// only body above the 8 MiB guard (TestEveryRequestBodyReadIsBounded), and it
// is read only after the session's platform administrator check, so no other
// caller can make the control plane buffer it.
const rebootRegistrationBodyLimit = 16<<20 + 64<<10

// rebootCollectionBodyLimit bounds the project retirement and collection
// admissions and the administrator repair request, which carry only
// identifiers, never a graph or receipt (userclient.RebootIdentifierRequestBytes).
const rebootCollectionBodyLimit = 16 << 10

func decodeReboot(w http.ResponseWriter, r *http.Request, out any) bool {
	if r.ContentLength > rebootBodyLimit {
		rebootBodyTooLarge(w, rebootBodyLimit)
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, rebootBodyLimit)
	return decodeRebootBody(w, r.Body, rebootBodyLimit, out)
}

func decodeRebootRegistration(w http.ResponseWriter, r *http.Request, out any) bool {
	if r.ContentLength > rebootRegistrationBodyLimit {
		rebootBodyTooLarge(w, rebootRegistrationBodyLimit)
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, rebootRegistrationBodyLimit)
	return decodeRebootBody(w, r.Body, rebootRegistrationBodyLimit, out)
}

func decodeRebootCollection(w http.ResponseWriter, r *http.Request, out any) bool {
	if r.ContentLength > rebootCollectionBodyLimit {
		rebootBodyTooLarge(w, rebootCollectionBodyLimit)
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, rebootCollectionBodyLimit)
	return decodeRebootBody(w, r.Body, rebootCollectionBodyLimit, out)
}

func decodeRebootBody(w http.ResponseWriter, body io.Reader, limit int64, out any) bool {
	d := json.NewDecoder(body)
	d.DisallowUnknownFields()
	e := d.Decode(out)
	if e == nil {
		if e = d.Decode(&struct{}{}); e == io.EOF {
			return true
		}
	}
	var over *http.MaxBytesError
	if errors.As(e, &over) {
		rebootBodyTooLarge(w, limit)
	} else {
		failure(w, 400, "invalid_request")
	}
	return false
}

// rebootBodyTooLarge is the typed refusal of a body over its route's bound.
func rebootBodyTooLarge(w http.ResponseWriter, limit int64) {
	writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"error": "request_too_large", "limit_bytes": limit})
}

func (h *Handler) rebootRequest(w http.ResponseWriter, r *http.Request, actor string, platformAdmin bool) bool {
	admin := r.URL.Path == "/v1/recovery/roots"
	repair := r.URL.Path == "/v1/recovery/collections/repair"
	p := strings.Split(strings.TrimPrefix(r.URL.Path, "/v1/projects/"), "/")
	retire := strings.HasPrefix(r.URL.Path, "/v1/projects/") && len(p) == 4 && p[1] == "machines" && p[3] == "reboot-retire"
	collect := strings.HasPrefix(r.URL.Path, "/v1/projects/") && len(p) == 4 && p[1] == "machines" && p[3] == "reboot-collect"
	status := strings.HasPrefix(r.URL.Path, "/v1/projects/") && len(p) == 5 && p[1] == "machines" && p[3] == "reboot-collect"
	if !admin && !retire && !repair && !collect && !status {
		return false
	}
	w.Header().Set("Cache-Control", "no-store")
	if h.machines == nil {
		failure(w, 404, "not_found")
		return true
	}
	if status {
		if r.Method != http.MethodGet {
			failure(w, 405, "method_not_allowed")
			return true
		}
		out, err := h.machines.RebootCollectionStatus(r.Context(), actor, p[0], p[2], p[4])
		if err != nil {
			machineError(w, err)
		} else {
			writeJSON(w, 200, out)
		}
		return true
	}
	if r.Method != http.MethodPost {
		failure(w, 405, "method_not_allowed")
		return true
	}
	if admin {
		// Authorize before reading the body: only a platform administrator's
		// registration is buffered up to rebootRegistrationBodyLimit. The store
		// re-checks the actor inside its transaction.
		if !platformAdmin {
			failure(w, 403, "unauthorized")
			return true
		}
		var in machines.RebootRegistration
		if !decodeRebootRegistration(w, r, &in) {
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
	if !decodeRebootCollection(w, r, &in) {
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
