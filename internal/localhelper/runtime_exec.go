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
	"github.com/shapehost/shapebox/internal/guestexec"
)

// RuntimeExecRequest carries a bounded guest command, never a host socket or path.
type RuntimeExecRequest struct {
	Command guestexec.Command    `json:"command"`
	Grant   executiongrant.Grant `json:"grant"`
}

type guestExecutor interface {
	Exec(context.Context, guestexec.Command, executiongrant.Grant, string) (guestexec.Result, error)
}

func (h *runtimeHandler) serveExec(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if r.Method != http.MethodPost || r.URL.RawQuery != "" || r.URL.ForceQuery || err != nil || media != "application/json" {
		http.Error(w, "invalid exec request", 400)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 65536)
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	var in RuntimeExecRequest
	if d.Decode(&in) != nil || d.Decode(&struct{}{}) != io.EOF || in.Command.Validate() != nil {
		http.Error(w, "invalid exec request", 400)
		return
	}
	c := in.Command
	hash, err := c.SHA256()
	if err != nil || c.NodeID != h.trust.NodeID || executiongrant.VerifyExecFor(h.trust.verifierFor(in.Grant), in.Grant, hash, c.NodeID, c.NodeGenerationSHA256, c.StartOperationID, c.ExecID, time.Now().UTC()) != nil {
		http.Error(w, "invalid exec authority", 403)
		return
	}
	executor, ok := h.manager.(guestExecutor)
	if !ok || h.generation == nil {
		http.Error(w, "exec unavailable", 409)
		return
	}
	// A new capability must bind this helper's actual current generation. Runtime
	// ownership and one-shot execution are checked again by the executor.
	generation, err := h.generation(r.Context())
	if err != nil || !generation.Valid() || generation.SHA256 != c.NodeGenerationSHA256 {
		http.Error(w, "runtime generation changed", 409)
		return
	}
	if executiongrant.VerifyExecFor(h.trust.verifierFor(in.Grant), in.Grant, hash, c.NodeID, c.NodeGenerationSHA256, c.StartOperationID, c.ExecID, time.Now().UTC()) != nil {
		http.Error(w, "exec authority expired", 403)
		return
	}
	ctx, cancel := context.WithDeadline(r.Context(), in.Grant.Payload.ExpiresAt)
	defer cancel()
	result, err := executor.Exec(ctx, c, in.Grant, h.trust.verifierFor(in.Grant))
	if err != nil || result.ValidateFor(c) != nil {
		// Command and output are private; never include backend errors in logs/HTTP.
		http.Error(w, "exec unavailable; inspect private command receipt", 409)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(result)
}

func RuntimeExec(ctx context.Context, socket string, in RuntimeExecRequest) (guestexec.Result, error) {
	var result guestexec.Result
	if in.Command.Validate() != nil {
		return result, errors.New("invalid exec command")
	}
	raw, err := json.Marshal(in)
	if err != nil {
		return result, err
	}
	if err = helperRequest(ctx, socket, 0, 40*time.Second, "POST", "/v1/linux-runtime/exec", bytes.NewReader(raw), &result); err != nil {
		return result, err
	}
	if result.ValidateFor(in.Command) != nil {
		return guestexec.Result{}, errors.New("invalid exec receipt binding")
	}
	return result, nil
}
