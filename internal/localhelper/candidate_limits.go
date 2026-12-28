package localhelper

import (
	"context"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"net/http"
	"strings"
)

const candidateLimitsPath = "/v1/linux-smoke/candidate-limits"
const limitsPrefix = candidateLimitsPath + "?challenge="

type candidateLimitsOperation func(context.Context, string) (hostruntime.CandidateLimits, error)

func serveCandidateLimits(w http.ResponseWriter, r *http.Request, observe candidateLimitsOperation) {
	challenge, ok := strings.CutPrefix(r.RequestURI, limitsPrefix)
	if r.Method != http.MethodGet || !ok || !hostruntime.ValidLimitsChallenge(challenge) || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
		http.Error(w, "invalid candidate limits request", http.StatusBadRequest)
		return
	}
	if observe == nil {
		http.Error(w, "candidate limits disabled", http.StatusNotFound)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), generationTimeout)
	defer cancel()
	c, err := observe(ctx, challenge)
	if err != nil || ctx.Err() != nil || !c.Answers(challenge) || !c.Stack.Valid() {
		http.Error(w, "candidate limits unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(c)
}
