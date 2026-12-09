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
	"github.com/shapehost/shapebox/internal/guestexecjob"
)

// RuntimeExecJobRequest carries one bounded control action for a long-running
// guest job: start, observe or cancel. Like exec, it never carries a host
// socket or path; the action's grant scope must match the action.
type RuntimeExecJobRequest struct {
	Action  string               `json:"action"`
	Command guestexecjob.Command `json:"command"`
	Grant   executiongrant.Grant `json:"grant"`
}

type guestJobExecutor interface {
	ExecJob(context.Context, string, guestexecjob.Command, executiongrant.Grant, string) (guestexecjob.Observation, error)
}

func (h *runtimeHandler) serveExecJob(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if r.Method != http.MethodPost || r.URL.RawQuery != "" || r.URL.ForceQuery || err != nil || media != "application/json" {
		http.Error(w, "invalid exec job request", 400)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 65536)
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	var in RuntimeExecJobRequest
	if d.Decode(&in) != nil || d.Decode(&struct{}{}) != io.EOF || !guestexecjob.ValidAction(in.Action) || in.Command.Validate() != nil {
		http.Error(w, "invalid exec job request", 400)
		return
	}
	c := in.Command
	scope := executiongrant.ExecJobScope(in.Action)
	hash, err := c.SHA256()
	verify := func() error {
		return executiongrant.VerifyExecJobFor(h.trust.verifierFor(in.Grant), in.Grant, scope, hash, c.NodeID, c.NodeGenerationSHA256, c.StartOperationID, c.JobID, time.Now().UTC())
	}
	if err != nil || c.NodeID != h.trust.NodeID || verify() != nil {
		http.Error(w, "invalid exec job authority", 403)
		return
	}
	executor, ok := h.manager.(guestJobExecutor)
	if !ok || h.generation == nil {
		http.Error(w, "exec job unavailable", 409)
		return
	}
	generation, err := h.generation(r.Context())
	if err != nil || !generation.Valid() || generation.SHA256 != c.NodeGenerationSHA256 {
		http.Error(w, "runtime generation changed", 409)
		return
	}
	if verify() != nil {
		http.Error(w, "exec job authority expired", 403)
		return
	}
	ctx, cancel := context.WithDeadline(r.Context(), in.Grant.Payload.ExpiresAt)
	defer cancel()
	o, err := executor.ExecJob(ctx, in.Action, c, in.Grant, h.trust.verifierFor(in.Grant))
	if err != nil || o.ValidateFor(c) != nil {
		// Command and output are private; never include backend errors.
		http.Error(w, "exec job unavailable; retry observation", 409)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(o)
}

// RuntimeExecJob is the node agent's client for one job control action.
func RuntimeExecJob(ctx context.Context, socket string, in RuntimeExecJobRequest) (guestexecjob.Observation, error) {
	var o guestexecjob.Observation
	if !guestexecjob.ValidAction(in.Action) || in.Command.Validate() != nil {
		return o, errors.New("invalid exec job command")
	}
	raw, err := json.Marshal(in)
	if err != nil {
		return o, err
	}
	if err = helperRequest(ctx, socket, 0, 20*time.Second, "POST", "/v1/linux-runtime/exec-job", bytes.NewReader(raw), &o); err != nil {
		return o, err
	}
	if o.ValidateFor(in.Command) != nil {
		return guestexecjob.Observation{}, errors.New("invalid exec job observation binding")
	}
	return o, nil
}
