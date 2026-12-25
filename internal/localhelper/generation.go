package localhelper

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// The GET budget includes time queued behind an existing validation.
// Only the heartbeat client waits the full budget plus transport margin.
const (
	generationGETTimeout       = 45 * time.Second
	heartbeatGenerationTimeout = generationGETTimeout + 5*time.Second
	generationTimeout          = 35 * time.Second
)

type generationOperation func(context.Context) (hostruntime.GenerationObservation, error)

func serveGeneration(w http.ResponseWriter, r *http.Request, observe generationOperation) {
	if r.Method != http.MethodGet || r.URL.RawQuery != "" || r.URL.ForceQuery || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
		http.Error(w, "invalid generation request", 400)
		return
	}
	if observe == nil {
		http.Error(w, "smoke profile disabled", 404)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), generationGETTimeout)
	defer cancel()
	g, e := observe(ctx)
	if e != nil || ctx.Err() != nil || !g.Valid() {
		http.Error(w, "generation unavailable", 503)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(g)
}

// Generation retains the existing client deadline for operator and reboot requests.
func Generation(ctx context.Context, path string) (hostruntime.GenerationObservation, error) {
	return requestGeneration(ctx, path, clientPeer{uid: 0}, generationTimeout)
}

// GenerationForHeartbeat allows a slower fresh observation on the monitoring path.
func GenerationForHeartbeat(ctx context.Context, path string) (hostruntime.GenerationObservation, error) {
	return requestGeneration(ctx, path, clientPeer{uid: 0}, heartbeatGenerationTimeout)
}

func requestGeneration(ctx context.Context, path string, peer clientPeer, timeout time.Duration) (hostruntime.GenerationObservation, error) {
	var g hostruntime.GenerationObservation
	if e := helperRequestForPeer(ctx, path, peer, timeout, http.MethodGet, "/v1/linux-smoke/generation", nil, &g); e != nil {
		return g, e
	}
	if !g.Valid() {
		return hostruntime.GenerationObservation{}, errors.New("invalid helper generation")
	}
	return g, nil
}
