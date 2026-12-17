package localhelper

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"io"
	"log"
	"mime"
	"net/http"
	"time"
)

type RuntimeStopRequest struct {
	Command         machines.Command     `json:"command"`
	Grant           executiongrant.Grant `json:"grant"`
	StopOperationID string               `json:"stop_operation_id"`
}

func (h *runtimeHandler) serveAuthorizedStop(w http.ResponseWriter, r *http.Request) {
	media, _, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if r.Method != "POST" || r.URL.RawQuery != "" || r.URL.ForceQuery || e != nil || media != "application/json" {
		http.Error(w, "invalid stop request", 400)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 65536)
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	var in RuntimeStopRequest
	if d.Decode(&in) != nil || d.Decode(&struct{}{}) != io.EOF || !in.Command.Valid() || !operationIDValid(in.StopOperationID) {
		http.Error(w, "invalid stop request", 400)
		return
	}
	c := in.Command
	if c.NodeID != h.trust.NodeID || executiongrant.VerifyStopFor(h.trust.verifierFor(in.Grant), in.Grant, c.SHA256(), c.NodeID, c.NodeGeneration, c.OperationID, in.StopOperationID, time.Now().UTC()) != nil {
		http.Error(w, "invalid stop authority", 403)
		return
	}
	// Stopping remains possible after readiness or artifact drift. Authority binds
	// the immutable command, and inspection must prove this helper owns it.
	ctx, cancel := context.WithDeadline(r.Context(), in.Grant.Payload.ExpiresAt)
	defer cancel()
	if ctx.Err() != nil {
		http.Error(w, "runtime stop canceled", http.StatusConflict)
		return
	}
	prior, e := h.manager.Inspect(ctx, c.OperationID)
	if e != nil || prior.OperationID != c.OperationID || prior.CommandSHA256 != c.SHA256() {
		http.Error(w, "runtime ownership unavailable", 409)
		return
	}
	if executiongrant.VerifyStopFor(h.trust.verifierFor(in.Grant), in.Grant, c.SHA256(), c.NodeID, c.NodeGeneration, c.OperationID, in.StopOperationID, time.Now().UTC()) != nil {
		http.Error(w, "stop authority expired", 403)
		return
	}
	if ctx.Err() != nil {
		http.Error(w, "runtime stop canceled", http.StatusConflict)
		return
	}
	var receipt hostruntime.PersistentStatus
	if authorized, ok := h.manager.(interface {
		StopAuthorized(context.Context, string, string, string) (hostruntime.PersistentStatus, error)
	}); ok {
		receipt, e = authorized.StopAuthorized(ctx, c.OperationID, c.SHA256(), in.StopOperationID)
	} else {
		receipt, e = h.manager.Stop(ctx, c.OperationID)
	}
	// Only log the fixed stage. Neither joined errors nor command fields
	// belong in this diagnostic. The wire refusal and retry policy stay unchanged.
	if errors.Is(e, hostruntime.ErrPersistentSourceTimeout) {
		log.Print("runtime_stop stage=source_verification outcome=deadline")
	}
	if e != nil || receipt.OperationID != c.OperationID || receipt.CommandSHA256 != c.SHA256() || receipt.State != "stopped" || !receipt.ValidObservation() || (receipt.Shutdown != nil && receipt.Shutdown.StopOperationID != in.StopOperationID) {
		http.Error(w, "stop unavailable; inspect owned journal", 409)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(receipt)
}
func RuntimeAuthorizedStop(ctx context.Context, socket string, in RuntimeStopRequest) (hostruntime.PersistentStatus, error) {
	var receipt hostruntime.PersistentStatus
	raw, e := json.Marshal(in)
	if e != nil {
		return receipt, e
	}
	if e = helperRequest(ctx, socket, 0, 95*time.Second, "POST", "/v1/linux-runtime/authorized-stop", bytes.NewReader(raw), &receipt); e != nil {
		return receipt, e
	}
	if !receipt.ValidObservation() || receipt.State != "stopped" || receipt.OperationID != in.Command.OperationID || receipt.CommandSHA256 != in.Command.SHA256() || (receipt.Shutdown != nil && receipt.Shutdown.StopOperationID != in.StopOperationID) {
		return hostruntime.PersistentStatus{}, errors.New("invalid stop receipt binding")
	}
	return receipt, nil
}
