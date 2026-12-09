package httpapi

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"github.com/shapehost/shapebox/internal/guestfile"
	"github.com/shapehost/shapebox/internal/machines"
)

// File uses a private bounded payload envelope; generic lifecycle/event body
// limits stay unchanged and no command data is sent through the operation feed.
func decodeFile(w http.ResponseWriter, r *http.Request, value any) bool {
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
func (h *Handler) guestFileRequest(w http.ResponseWriter, r *http.Request, actor string) bool {
	if !strings.HasPrefix(r.URL.Path, "/v1/projects/") {
		return false
	}
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/v1/projects/"), "/")
	if (len(parts) != 4 && len(parts) != 5) || parts[0] == "" || parts[1] != "machines" || parts[2] == "" || parts[3] != "files" {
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
			machines.FileInput
		}
		if !decodeFile(w, r, &in) {
			return true
		}
		record, replayed, err := h.machines.AdmitFile(r.Context(), actor, parts[0], parts[2], in.Key, in.FileInput)
		if err != nil {
			machineError(w, err)
			return true
		}
		writeJSON(w, 202, map[string]any{"file": record, "replayed": replayed})
		return true
	}
	if len(parts) == 5 && parts[4] != "" && r.Method == http.MethodGet {
		record, err := h.machines.GetFile(r.Context(), actor, parts[0], parts[2], parts[4])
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

func isNodeFileRoute(path string) bool {
	return path == "/v1/nodes/files/next" || path == "/v1/nodes/files/authorize" || path == "/v1/nodes/files/complete"
}

// Called only after machineRequest checks JSON, forbidden browser credentials,
// and a verified TLS certificate. Store methods recheck current DB authority.
func (h *Handler) nodeFileRequest(w http.ResponseWriter, r *http.Request) bool {
	if !isNodeFileRoute(r.URL.Path) {
		return false
	}
	w.Header().Set("Cache-Control", "no-store")
	if h.machines == nil {
		failure(w, 404, "not_found")
		return true
	}
	leaf := r.TLS.PeerCertificates[0]
	switch r.URL.Path {
	case "/v1/nodes/files/next":
		var in struct{}
		if !decodeFile(w, r, &in) {
			return true
		}
		command, err := h.machines.NextFile(r.Context(), leaf)
		if err != nil {
			machineError(w, err)
			return true
		}
		writeJSON(w, 200, map[string]any{"command": command})
	case "/v1/nodes/files/authorize":
		var in struct {
			FileID        string `json:"file_id"`
			CommandSHA256 string `json:"command_sha256"`
		}
		if !decodeFile(w, r, &in) {
			return true
		}
		grant, err := h.machines.AuthorizeFile(r.Context(), leaf, in.FileID, in.CommandSHA256)
		if err != nil {
			machineError(w, err)
			return true
		}
		writeJSON(w, 200, grant)
	case "/v1/nodes/files/complete":
		var in struct {
			Command guestfile.Command `json:"command"`
			Result  guestfile.Result  `json:"result"`
		}
		if !decodeFile(w, r, &in) {
			return true
		}
		receipt, err := h.machines.CompleteFile(r.Context(), leaf, in.Command, in.Result)
		if err != nil {
			machineError(w, err)
			return true
		}
		writeJSON(w, 200, receipt)
	}
	return true
}
