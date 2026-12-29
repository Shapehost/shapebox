package localhelper

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

type RuntimeSnapshotRequest struct {
	Command hostruntime.SnapshotCommand `json:"command"`
	Grant   executiongrant.Grant        `json:"grant"`
}

type runtimeSnapshotter interface {
	Snapshot(context.Context, hostruntime.SnapshotCommand) (hostruntime.SnapshotResult, error)
}

func snapshotGrantScope(action string) string {
	switch action {
	case "create":
		return executiongrant.SnapshotCreateScope
	case "delete":
		return executiongrant.SnapshotDeleteScope
	default:
		return ""
	}
}

func (h *runtimeHandler) serveSnapshot(w http.ResponseWriter, r *http.Request) {
	manager, ok := h.manager.(runtimeSnapshotter)
	if !ok {
		http.Error(w, "snapshot runtime disabled", 404)
		return
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if r.Method != "POST" || r.URL.RawQuery != "" || r.URL.ForceQuery || err != nil || media != "application/json" {
		http.Error(w, "invalid snapshot request", 400)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 65536)
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	var in RuntimeSnapshotRequest
	if d.Decode(&in) != nil || d.Decode(&struct{}{}) != io.EOF || !in.Command.Valid() {
		http.Error(w, "invalid snapshot request", 400)
		return
	}
	c := in.Command
	verify := func() error {
		return executiongrant.VerifySnapshotFor(h.trust.verifierFor(in.Grant), in.Grant, snapshotGrantScope(c.Action), c.SHA256(), c.SourceNodeID, c.SourceNodeGenerationSHA256, c.OperationID, time.Now().UTC())
	}
	if c.SourceNodeID != h.trust.NodeID || verify() != nil {
		http.Error(w, "invalid snapshot authority", 403)
		return
	}
	if c.Action == "create" {
		if h.generation == nil {
			http.Error(w, "snapshot generation unavailable", 409)
			return
		}
		g, err := h.generation(r.Context())
		if err != nil || !g.Valid() || g.SHA256 != c.SourceNodeGenerationSHA256 || g.Generation.ProfileSHA256 != c.QualifiedProfileSHA256 {
			http.Error(w, "snapshot generation changed", 409)
			return
		}
	}
	// Deletion remains possible after host qualification drift. Exact immutable
	// snapshot ownership and manifest checks remain the runtime's responsibility.
	if verify() != nil {
		http.Error(w, "snapshot authority expired", 403)
		return
	}
	ctx, cancel := context.WithDeadline(r.Context(), in.Grant.Payload.ExpiresAt)
	defer cancel()
	result, err := manager.Snapshot(ctx, c)
	if err != nil {
		http.Error(w, "snapshot unavailable; inspect owned journal", 409)
		return
	}
	if result.ValidateFor(c) != nil {
		http.Error(w, "invalid snapshot receipt", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(result)
}

func RuntimeSnapshot(ctx context.Context, socket string, in RuntimeSnapshotRequest) (hostruntime.SnapshotResult, error) {
	var result hostruntime.SnapshotResult
	if !in.Command.Valid() {
		return result, errors.New("invalid snapshot command")
	}
	raw, err := json.Marshal(in)
	if err != nil {
		return result, err
	}
	if err = helperRequest(ctx, socket, 0, 95*time.Second, "POST", "/v1/linux-runtime/snapshot", bytes.NewReader(raw), &result); err != nil {
		return result, snapshotRequestFailure(err)
	}
	if result.ValidateFor(in.Command) != nil {
		return hostruntime.SnapshotResult{}, errors.New("invalid snapshot receipt binding")
	}
	return result, nil
}

// Only transport loss and an operation refusal may defer this source.
// An invalid success response or untrusted socket stops reconciliation.
func snapshotRequestFailure(err error) error {
	var rejection *HelperRejection
	if errors.Is(err, errHelperTransportLost) || errors.As(err, &rejection) && rejection.Status == http.StatusConflict {
		return hostruntime.ErrSnapshotUnavailable
	}
	return err
}
