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

type RuntimeDeleteRequest struct {
	Command           machines.Command     `json:"command"`
	Grant             executiongrant.Grant `json:"grant"`
	DeleteOperationID string               `json:"delete_operation_id"`
}
type runtimeDeleter interface {
	Delete(context.Context, string, string, string) (hostruntime.DeleteReceipt, error)
}

func (h *runtimeHandler) serveDelete(w http.ResponseWriter, r *http.Request) {
	manager, ok := h.manager.(runtimeDeleter)
	if !ok {
		http.Error(w, "runtime deletion disabled", 404)
		return
	}
	media, _, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if r.Method != "POST" || r.URL.RawQuery != "" || r.URL.ForceQuery || e != nil || media != "application/json" {
		http.Error(w, "invalid deletion request", 400)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 65536)
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	var in RuntimeDeleteRequest
	if d.Decode(&in) != nil || d.Decode(&struct{}{}) != io.EOF || !in.Command.Valid() || !operationIDValid(in.DeleteOperationID) {
		http.Error(w, "invalid deletion request", 400)
		return
	}
	c := in.Command
	if c.NodeID != h.trust.NodeID || executiongrant.VerifyDeleteFor(h.trust.verifierFor(in.Grant), in.Grant, c.SHA256(), c.NodeID, c.NodeGeneration, c.OperationID, in.DeleteOperationID, time.Now().UTC()) != nil {
		http.Error(w, "invalid deletion authority", 403)
		return
	}
	// Cleanup remains possible after artifact/generation drift. The manager checks
	// its immutable local command binding and stopped ownership before any removal.
	ctx, cancel := context.WithDeadline(r.Context(), in.Grant.Payload.ExpiresAt)
	defer cancel()
	receipt, e := manager.Delete(ctx, c.OperationID, c.SHA256(), in.DeleteOperationID)
	if e != nil {
		http.Error(w, "deletion unavailable; inspect owned journal", 409)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(receipt)
}
func RuntimeDelete(ctx context.Context, socket string, in RuntimeDeleteRequest) (hostruntime.DeleteReceipt, error) {
	var receipt hostruntime.DeleteReceipt
	raw, e := json.Marshal(in)
	if e != nil {
		return receipt, e
	}
	if e = helperRequest(ctx, socket, 0, 95*time.Second, "POST", "/v1/linux-runtime/delete", bytes.NewReader(raw), &receipt); e != nil {
		return receipt, e
	}
	if !receipt.Valid() || receipt.OriginalOperationID != in.Command.OperationID || receipt.DeleteOperationID != in.DeleteOperationID || receipt.CommandSHA256 != in.Command.SHA256() {
		return hostruntime.DeleteReceipt{}, errors.New("invalid deletion receipt binding")
	}
	return receipt, nil
}
