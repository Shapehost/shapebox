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
	"github.com/shapehost/shapebox/internal/guestpty"
)

// RuntimePTYDiscoveryRequest carries a bounded guest command, never a host socket or path.
type RuntimePTYDiscoveryRequest struct {
	Discovery guestpty.Discovery   `json:"discovery"`
	Grant     executiongrant.Grant `json:"grant"`
}

type guestPTYDiscoverer interface {
	DiscoverPTY(context.Context, guestpty.Discovery, executiongrant.Grant, string) (guestpty.DiscoveryResult, error)
}

func (h *runtimeHandler) servePTYDiscovery(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if r.Method != http.MethodPost || r.URL.RawQuery != "" || r.URL.ForceQuery || err != nil || media != "application/json" {
		http.Error(w, "invalid PTY request", 400)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 65536)
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	var in RuntimePTYDiscoveryRequest
	if d.Decode(&in) != nil || d.Decode(&struct{}{}) != io.EOF || in.Discovery.Validate() != nil {
		http.Error(w, "invalid PTY request", 400)
		return
	}
	c := in.Discovery
	hash, err := c.SHA256()
	if err != nil || c.NodeID != h.trust.NodeID || executiongrant.VerifyPTYDiscoveryFor(h.trust.verifierFor(in.Grant), in.Grant, hash, c.NodeID, c.NodeGenerationSHA256, c.StartOperationID, time.Now().UTC()) != nil {
		http.Error(w, "invalid PTY authority", 403)
		return
	}
	executor, ok := h.manager.(guestPTYDiscoverer)
	if !ok || h.generation == nil {
		http.Error(w, "PTY unavailable", 409)
		return
	}
	// A new capability must bind this helper's actual current generation. Runtime
	// ownership and one-shot PTY access are checked again by the executor.
	generation, err := h.generation(r.Context())
	if err != nil || !generation.Valid() || generation.SHA256 != c.NodeGenerationSHA256 {
		http.Error(w, "runtime generation changed", 409)
		return
	}
	if executiongrant.VerifyPTYDiscoveryFor(h.trust.verifierFor(in.Grant), in.Grant, hash, c.NodeID, c.NodeGenerationSHA256, c.StartOperationID, time.Now().UTC()) != nil {
		http.Error(w, "PTY authority expired", 403)
		return
	}
	deadline := time.Now().Add(10 * time.Second)
	if in.Grant.Payload.ExpiresAt.Before(deadline) {
		deadline = in.Grant.Payload.ExpiresAt
	}
	ctx, cancel := context.WithDeadline(r.Context(), deadline)
	defer cancel()
	result, err := executor.DiscoverPTY(ctx, c, in.Grant, h.trust.verifierFor(in.Grant))
	if err != nil || result.ValidateFor(c) != nil {
		// Discovery and output are private; never include backend errors in logs/HTTP.
		http.Error(w, "PTY unavailable; operation outcome may be unknown", 409)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(result)
}

func RuntimePTYDiscovery(ctx context.Context, socket string, in RuntimePTYDiscoveryRequest) (guestpty.DiscoveryResult, error) {
	var result guestpty.DiscoveryResult
	if in.Discovery.Validate() != nil {
		return result, errors.New("invalid PTY command")
	}
	raw, err := json.Marshal(in)
	if err != nil {
		return result, err
	}
	if err = helperRequest(ctx, socket, 0, 15*time.Second, "POST", "/v1/linux-runtime/pty-discovery", bytes.NewReader(raw), &result); err != nil {
		return result, err
	}
	if result.ValidateFor(in.Discovery) != nil {
		return guestpty.DiscoveryResult{}, errors.New("invalid PTY receipt binding")
	}
	return result, nil
}
