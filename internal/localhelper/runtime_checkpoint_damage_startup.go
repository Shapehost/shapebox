package localhelper

import (
	"context"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"reflect"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

type damageStartupManager interface {
	LookupDamageStartup(context.Context, hostruntime.DamageStartupRef) (hostruntime.CheckpointDamageRecoveryResult, error)
	ManageDamageStartup(context.Context, hostruntime.CheckpointDamageRecoveryResult) (hostruntime.PersistentStatus, error)
}

type damageStartupAck struct {
	ResultSHA256 string `json:"result_sha256"`
}

func (h *runtimeHandler) serveDamageStartup(w http.ResponseWriter, r *http.Request, manage bool) {
	w.Header().Set("Cache-Control", "no-store")
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if r.Method != "POST" || r.URL.RawQuery != "" || r.URL.ForceQuery || err != nil || media != "application/json" {
		http.Error(w, "invalid recovery request", 400)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 65536)
	defer r.Body.Close()
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	var q hostruntime.DamageStartupRef
	var startup hostruntime.CheckpointDamageRecoveryResult
	var input any = &q
	if manage {
		input = &startup
	}
	if d.Decode(input) != nil || d.Decode(new(any)) != io.EOF || (!manage && !q.Valid()) || (manage && startup.SHA256() == "") {
		http.Error(w, "invalid recovery request", 400)
		return
	}
	node := h.trust.NodeID
	if node == "" || h.historicalGeneration != "" || (manage && startup.Command.Candidate.Fence.Command.Resume().Manifest.Source.NodeID != node) {
		http.Error(w, "invalid recovery owner", 403)
		return
	}
	m, ok := h.manager.(damageStartupManager)
	if !ok || r.Context().Err() != nil {
		http.Error(w, "recovery unavailable", 409)
		return
	}
	var out any
	if manage {
		status, e := m.ManageDamageStartup(r.Context(), startup)
		if e != nil || !reflect.DeepEqual(status, startup.Status) {
			http.Error(w, "recovery unavailable", 409)
			return
		}
		out = damageStartupAck{startup.SHA256()}
	} else {
		result, e := m.LookupDamageStartup(r.Context(), q)
		if e != nil || !q.Matches(result, node) {
			http.Error(w, "recovery unavailable", 409)
			return
		}
		out = result
	}
	raw, err := json.Marshal(out)
	if err != nil || len(raw) > responseLimit {
		http.Error(w, "recovery unavailable", 409)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write(raw)
}

// RuntimeDamageStartup never falls back to launching a missing runtime.
// Require the independently supplied local node and command identity
// before requesting handoff of the full observed result.
func RuntimeDamageStartup(ctx context.Context, socket, node string, q hostruntime.DamageStartupRef) (hostruntime.CheckpointDamageRecoveryResult, error) {
	var zero, r hostruntime.CheckpointDamageRecoveryResult
	if !q.Valid() || node == "" {
		return zero, hostruntime.ErrInvalid
	}
	if err := checkpointRequest(ctx, socket, "damage-startup-lookup", q, &r); err != nil {
		return zero, err
	}
	if !q.Matches(r, node) {
		return zero, hostruntime.ErrInvalid
	}
	var ack damageStartupAck
	if err := checkpointRequest(ctx, socket, "damage-startup-manage", r, &ack); err != nil {
		return zero, err
	}
	if ack.ResultSHA256 != r.SHA256() {
		return zero, hostruntime.ErrInvalid
	}
	return r, nil
}
