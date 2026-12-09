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
	"github.com/shapehost/shapebox/internal/guestfile"
)

// RuntimeFileRequest carries a bounded guest command, never a host socket or path.
type RuntimeFileRequest struct {
	Command guestfile.Command    `json:"command"`
	Grant   executiongrant.Grant `json:"grant"`
}

type guestFiler interface {
	File(context.Context, guestfile.Command, executiongrant.Grant, string) (guestfile.Result, error)
}

func (h *runtimeHandler) serveFile(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if r.Method != http.MethodPost || r.URL.RawQuery != "" || r.URL.ForceQuery || err != nil || media != "application/json" {
		http.Error(w, "invalid file request", 400)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 65536)
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	var in RuntimeFileRequest
	if d.Decode(&in) != nil || d.Decode(&struct{}{}) != io.EOF || in.Command.Validate() != nil {
		http.Error(w, "invalid file request", 400)
		return
	}
	c := in.Command
	hash, err := c.SHA256()
	if err != nil || c.NodeID != h.trust.NodeID || executiongrant.VerifyFileFor(h.trust.verifierFor(in.Grant), in.Grant, hash, c.NodeID, c.NodeGenerationSHA256, c.StartOperationID, c.FileID, time.Now().UTC()) != nil {
		http.Error(w, "invalid file authority", 403)
		return
	}
	executor, ok := h.manager.(guestFiler)
	if !ok || h.generation == nil {
		http.Error(w, "file unavailable", 409)
		return
	}
	// A new capability must bind this helper's actual current generation. Runtime
	// ownership and one-shot file access are checked again by the executor.
	generation, err := h.generation(r.Context())
	if err != nil || !generation.Valid() || generation.SHA256 != c.NodeGenerationSHA256 {
		http.Error(w, "runtime generation changed", 409)
		return
	}
	if executiongrant.VerifyFileFor(h.trust.verifierFor(in.Grant), in.Grant, hash, c.NodeID, c.NodeGenerationSHA256, c.StartOperationID, c.FileID, time.Now().UTC()) != nil {
		http.Error(w, "file authority expired", 403)
		return
	}
	ctx, cancel := context.WithDeadline(r.Context(), in.Grant.Payload.ExpiresAt)
	defer cancel()
	result, err := executor.File(ctx, c, in.Grant, h.trust.verifierFor(in.Grant))
	if err != nil || result.ValidateFor(c) != nil {
		// Command and output are private; never include backend errors in logs/HTTP.
		http.Error(w, "file unavailable; inspect private command receipt", 409)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(result)
}

func RuntimeFile(ctx context.Context, socket string, in RuntimeFileRequest) (guestfile.Result, error) {
	var result guestfile.Result
	if in.Command.Validate() != nil {
		return result, errors.New("invalid file command")
	}
	raw, err := json.Marshal(in)
	if err != nil {
		return result, err
	}
	if err = helperRequest(ctx, socket, 0, 40*time.Second, "POST", "/v1/linux-runtime/file", bytes.NewReader(raw), &result); err != nil {
		return result, err
	}
	if result.ValidateFor(in.Command) != nil {
		return guestfile.Result{}, errors.New("invalid file receipt binding")
	}
	return result, nil
}
