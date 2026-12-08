package localhelper

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestfilestream"
	"io"
	"net/http"
	"time"
)

const fileStreamWarmPath = "/v1/linux-runtime/file-stream-warm-cleanup"

type FileStreamWarmCleanupRequest struct {
	Operation string                      `json:"operation"`
	Cleanup   guestfilestream.WarmCleanup `json:"cleanup"`
	Grant     executiongrant.Grant        `json:"grant"`
}
type fileStreamWarmExecutor interface {
	FileStreamWarmCleanup(context.Context, string, guestfilestream.WarmCleanup, executiongrant.Grant, string) (guestfilestream.Status, error)
}

func warmCleanupScope(op string) string {
	switch op {
	case "lookup":
		return executiongrant.FileStreamWarmLookupScope
	case "release":
		return executiongrant.FileStreamWarmReleaseScope
	}
	return ""
}
func (h *runtimeHandler) serveFileStreamWarm(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != "POST" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.Header.Get("Content-Type") != "application/json" {
		http.Error(w, "invalid cleanup request", 400)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, guestfilestream.MaxWarmCleanupBytes+8192)
	defer r.Body.Close()
	var in FileStreamWarmCleanupRequest
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if d.Decode(&in) != nil || d.Decode(new(any)) != io.EOF {
		http.Error(w, "invalid cleanup request", 400)
		return
	}
	scope := warmCleanupScope(in.Operation)
	if scope == "" || in.Cleanup.Target.NodeID != h.trust.NodeID || executiongrant.VerifyFileStreamWarmFor(h.trust.verifierFor(in.Grant), in.Grant, scope, in.Cleanup, time.Now().UTC()) != nil {
		http.Error(w, "invalid cleanup authority", 403)
		return
	}
	executor, ok := h.manager.(fileStreamWarmExecutor)
	if !ok {
		http.Error(w, "cleanup unavailable", 409)
		return
	}
	// Historical cleanup intentionally does not demand the old generation still
	// be the freshly observed host generation. The signed target and complete
	// local warm lineage are independently checked by the runtime manager.
	ctx, cancel := context.WithDeadline(r.Context(), in.Grant.Payload.ExpiresAt)
	defer cancel()
	result, e := executor.FileStreamWarmCleanup(ctx, in.Operation, in.Cleanup, in.Grant, h.trust.verifierFor(in.Grant))
	if e != nil || !result.ValidFor(in.Cleanup.Command) {
		http.Error(w, "cleanup unavailable", 409)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(result)
}
func FileStreamWarmCleanup(ctx context.Context, socket, operation string, q guestfilestream.WarmCleanup, g executiongrant.Grant) (guestfilestream.Status, error) {
	var result guestfilestream.Status
	b, e := json.Marshal(FileStreamWarmCleanupRequest{operation, q, g})
	if e != nil {
		return result, e
	}
	e = helperRequest(ctx, socket, 0, 35*time.Second, "POST", fileStreamWarmPath, bytes.NewReader(b), &result)
	if e == nil && !result.ValidFor(q.Command) {
		return guestfilestream.Status{}, guestfilestream.ErrInvalid
	}
	return result, e
}
