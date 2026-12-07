package httpapi

import (
	"errors"
	"net/http"

	"github.com/ccycv/agents-cloud/internal/enrollment"
)

// Node CA rotation routes (OPS-05 K2b and the K3 cut-over, docs/design/authority-key-rotation.md
// §2.7). Platform administrators only; every POST is CSRF-protected and
// step-up sensitive like the other administrator mutations.
const (
	nodeCARotationPath        = "/v1/node-ca-rotation"
	nodeCARotationStagePath   = "/v1/node-ca-rotation/stage"
	nodeCARotationRetirePath  = "/v1/node-ca-rotation/retire"
	nodeCARotationCutoverPath = "/v1/node-ca-rotation/cutover"
)

func (h *Handler) nodeCARotationRequest(w http.ResponseWriter, r *http.Request, actor string) bool {
	path := r.URL.Path
	if path != nodeCARotationPath && path != nodeCARotationStagePath && path != nodeCARotationRetirePath && path != nodeCARotationCutoverPath {
		return false
	}
	if h.enrollment == nil {
		failure(w, 404, "not_found")
		return true
	}
	if path == nodeCARotationPath {
		if r.Method != http.MethodGet {
			failure(w, 405, "method_not_allowed")
			return true
		}
		st, err := h.enrollment.NodeCARotationStatus(r.Context(), actor)
		if err != nil {
			nodeCARotationError(w, err)
			return true
		}
		writeJSON(w, 200, st)
		return true
	}
	if r.Method != http.MethodPost {
		failure(w, 405, "method_not_allowed")
		return true
	}
	switch path {
	case nodeCARotationStagePath:
		var input struct {
			VerifyCASHA256 string `json:"verify_ca_sha256"`
		}
		if !decode(w, r, &input) {
			return true
		}
		st, err := h.enrollment.StageNodeCA(r.Context(), actor, input.VerifyCASHA256)
		if err != nil {
			nodeCARotationError(w, err)
			return true
		}
		writeJSON(w, 200, st)
	case nodeCARotationRetirePath:
		var input struct {
			CAPEM string `json:"ca_pem"`
		}
		if !decode(w, r, &input) {
			return true
		}
		st, err := h.enrollment.RetireNodeCA(r.Context(), actor, []byte(input.CAPEM))
		if err != nil {
			nodeCARotationError(w, err)
			return true
		}
		writeJSON(w, 200, st)
	default:
		var input struct {
			FromCA  string   `json:"from_ca_sha256"`
			ToCA    string   `json:"to_ca_sha256"`
			Exclude []string `json:"exclude"`
		}
		if !decode(w, r, &input) {
			return true
		}
		st, err := h.enrollment.CutOverNodeCA(r.Context(), actor, input.FromCA, input.ToCA, input.Exclude)
		if err != nil {
			nodeCARotationError(w, err)
			return true
		}
		writeJSON(w, 200, st)
	}
	return true
}

// nodeCARotationError answers a typed rotation refusal as 409 with its
// reason; everything else as nodeError.
func nodeCARotationError(w http.ResponseWriter, err error) {
	var refusal *enrollment.NodeCARotationError
	if errors.As(err, &refusal) {
		failure(w, 409, refusal.Reason)
		return
	}
	nodeError(w, err)
}
