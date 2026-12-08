package localhelper

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"net/http"
	"time"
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
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	g, e := observe(ctx)
	if e != nil || !g.Valid() {
		http.Error(w, "generation unavailable", 503)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(g)
}
func Generation(ctx context.Context, path string) (hostruntime.GenerationObservation, error) {
	var g hostruntime.GenerationObservation
	if e := helperRequest(ctx, path, 0, 35*time.Second, http.MethodGet, "/v1/linux-smoke/generation", nil, &g); e != nil {
		return g, e
	}
	if !g.Valid() {
		return hostruntime.GenerationObservation{}, errors.New("invalid helper generation")
	}
	return g, nil
}
