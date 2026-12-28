package localhelper

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

const stoppedStackPath = "/v1/linux-smoke/stopped-stack"

type stoppedStackOperation func(context.Context) (hostruntime.StoppedStackObservation, error)

func serveStoppedStack(w http.ResponseWriter, r *http.Request, observe stoppedStackOperation) {
	if r.Method != http.MethodGet || r.RequestURI != stoppedStackPath || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
		http.Error(w, "invalid stopped stack request", http.StatusBadRequest)
		return
	}
	if observe == nil {
		http.Error(w, "stopped stack disabled", http.StatusNotFound)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), generationTimeout)
	defer cancel()
	s, err := observe(ctx)
	if err != nil || ctx.Err() != nil || !s.Valid() {
		http.Error(w, "stopped stack unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(s)
}
