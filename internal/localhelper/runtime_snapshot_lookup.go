package localhelper

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"io"
	"mime"
	"net/http"
	"time"
)

type snapshotLookupResponse struct {
	Version       int                         `json:"version"`
	OperationID   string                      `json:"operation_id"`
	CommandSHA256 string                      `json:"command_sha256"`
	Found         bool                        `json:"found"`
	Result        *hostruntime.SnapshotResult `json:"result,omitempty"`
}

func (h *runtimeHandler) serveSnapshotLookup(w http.ResponseWriter, r *http.Request) {
	manager, ok := h.manager.(interface {
		LookupSnapshot(context.Context, hostruntime.SnapshotCommand) (hostruntime.SnapshotResult, bool, error)
	})
	if !ok {
		http.Error(w, "snapshot lookup unavailable", 404)
		return
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if r.Method != "POST" || r.URL.RawQuery != "" || r.URL.ForceQuery || err != nil || media != "application/json" {
		http.Error(w, "invalid snapshot lookup", 400)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 65536)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	var command hostruntime.SnapshotCommand
	if decoder.Decode(&command) != nil || decoder.Decode(&struct{}{}) != io.EOF || !command.Valid() {
		http.Error(w, "invalid snapshot lookup", 400)
		return
	}
	if command.SourceNodeID != h.trust.NodeID {
		http.Error(w, "snapshot node mismatch", 403)
		return
	}
	// The helper socket already enforces its configured node UID. This path can
	// only retrieve a verified terminal receipt; it has no mutation authority.
	result, found, err := manager.LookupSnapshot(r.Context(), command)
	if err != nil {
		http.Error(w, "snapshot ownership uncertain", 409)
		return
	}
	if found && result.ValidateFor(command) != nil {
		http.Error(w, "invalid snapshot receipt", http.StatusInternalServerError)
		return
	}
	response := snapshotLookupResponse{Version: 1, OperationID: command.OperationID, CommandSHA256: command.SHA256(), Found: found}
	if found {
		response.Result = &result
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(response)
}
func RuntimeSnapshotLookup(ctx context.Context, socket string, command hostruntime.SnapshotCommand) (hostruntime.SnapshotResult, bool, error) {
	var response snapshotLookupResponse
	var zero hostruntime.SnapshotResult
	if !command.Valid() {
		return zero, false, errors.New("invalid snapshot lookup command")
	}
	raw, err := json.Marshal(command)
	if err != nil {
		return zero, false, err
	}
	if err = helperRequest(ctx, socket, 0, 95*time.Second, "POST", "/v1/linux-runtime/snapshot-lookup", bytes.NewReader(raw), &response); err != nil {
		return zero, false, snapshotRequestFailure(err)
	}
	if response.Version != 1 || response.OperationID != command.OperationID || response.CommandSHA256 != command.SHA256() || (response.Found != (response.Result != nil)) {
		return zero, false, errors.New("invalid snapshot lookup binding")
	}
	if !response.Found {
		return zero, false, nil
	}
	if response.Result.ValidateFor(command) != nil {
		return zero, false, errors.New("invalid snapshot historical result")
	}
	return *response.Result, true, nil
}
