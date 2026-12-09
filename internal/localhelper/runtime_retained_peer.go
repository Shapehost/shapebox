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
	"mime"
	"net/http"
	"time"
)

type retainedPeerManager interface {
	LookupRetainedStopped(context.Context, string, string) (hostruntime.PersistentStatus, error)
	DeleteRetainedStopped(context.Context, string, string, string) (hostruntime.DeleteReceipt, error)
}

func (h *runtimeHandler) serveRetainedPeer(w http.ResponseWriter, r *http.Request) {
	manager, ok := h.manager.(retainedPeerManager)
	if !ok {
		http.Error(w, "retained peer unavailable", 404)
		return
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if r.Method != "POST" || r.URL.RawQuery != "" || r.URL.ForceQuery || err != nil || media != "application/json" {
		http.Error(w, "invalid retained request", 400)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 65536)
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	var in RuntimeDeleteRequest
	if d.Decode(&in) != nil || d.Decode(&struct{}{}) != io.EOF || !in.Command.Valid() {
		http.Error(w, "invalid retained binding", 400)
		return
	}
	c := in.Command
	if c.NodeID != h.trust.NodeID || !h.historicalGenerationAllowed(c.NodeGeneration) {
		http.Error(w, "foreign retained binding", 403)
		return
	}
	switch r.URL.Path {
	case "/v1/linux-runtime/retained-stopped":
		if in.DeleteOperationID != "" || in.Grant != (executiongrant.Grant{}) {
			http.Error(w, "lookup takes no mutation authority", 400)
			return
		}
		status, err := manager.LookupRetainedStopped(r.Context(), c.OperationID, c.SHA256())
		if err != nil || !status.ValidObservation() || status.State != "stopped" || status.OperationID != c.OperationID || status.CommandSHA256 != c.SHA256() {
			http.Error(w, "retained stop unavailable", 409)
			return
		}
		json.NewEncoder(w).Encode(status)
	case "/v1/linux-runtime/retained-delete":
		if !operationIDValid(in.DeleteOperationID) || executiongrant.VerifyDeleteFor(h.trust.verifierFor(in.Grant), in.Grant, c.SHA256(), c.NodeID, c.NodeGeneration, c.OperationID, in.DeleteOperationID, time.Now().UTC()) != nil {
			http.Error(w, "invalid retained deletion authority", 403)
			return
		}
		ctx, cancel := context.WithDeadline(r.Context(), in.Grant.Payload.ExpiresAt)
		defer cancel()
		receipt, err := manager.DeleteRetainedStopped(ctx, c.OperationID, c.SHA256(), in.DeleteOperationID)
		if err != nil || !receipt.Valid() || receipt.OriginalOperationID != c.OperationID || receipt.CommandSHA256 != c.SHA256() || receipt.DeleteOperationID != in.DeleteOperationID {
			http.Error(w, "retained deletion unavailable", 409)
			return
		}
		json.NewEncoder(w).Encode(receipt)
	default:
		http.Error(w, "unknown retained request", 404)
	}
}
func RetainedStopped(ctx context.Context, socket string, c machines.Command) (*hostruntime.PersistentStatus, error) {
	raw, err := json.Marshal(RuntimeDeleteRequest{Command: c})
	if err != nil {
		return nil, err
	}
	var s hostruntime.PersistentStatus
	if err = helperRequest(ctx, socket, 0, 35*time.Second, "POST", "/v1/linux-runtime/retained-stopped", bytes.NewReader(raw), &s); err != nil {
		return nil, err
	}
	if !s.ValidObservation() || s.State != "stopped" || s.OperationID != c.OperationID || s.CommandSHA256 != c.SHA256() {
		return nil, errors.New("invalid retained normal stop")
	}
	return &s, nil
}
func RetainedDelete(ctx context.Context, socket string, in RuntimeDeleteRequest) (hostruntime.DeleteReceipt, error) {
	var receipt hostruntime.DeleteReceipt
	raw, err := json.Marshal(in)
	if err != nil {
		return receipt, err
	}
	if err = helperRequest(ctx, socket, 0, 95*time.Second, "POST", "/v1/linux-runtime/retained-delete", bytes.NewReader(raw), &receipt); err != nil {
		return receipt, err
	}
	if !receipt.Valid() || receipt.OriginalOperationID != in.Command.OperationID || receipt.CommandSHA256 != in.Command.SHA256() || receipt.DeleteOperationID != in.DeleteOperationID {
		return hostruntime.DeleteReceipt{}, errors.New("invalid retained deletion receipt")
	}
	return receipt, nil
}
