package httpapi

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/machines"
)

// NewWithUpgradeAuthorization enables one independently provisioned actor
// on the existing TLS session handler. Never create an issuer per request.
// The operator must keep a single writer for this actor across replicas.
func NewWithUpgradeAuthorization(service *auth.Service, cfg config.Config, store *machines.Store, actor string, source machines.UpgradeAuthorizationSource) (http.Handler, error) {
	handler, err := NewWithMachines(service, cfg, nil, store)
	if err != nil {
		return nil, err
	}
	if err := EnableUpgradeAuthorization(handler, actor, source); err != nil {
		return nil, err
	}
	return handler, nil
}

// EnableUpgradeAuthorization attaches one operator to the assembled TLS
// handler before serving. Keep its enrollment, relays and heartbeat reviews.
// A second registration cannot replace the actor, source or refusal window.
func EnableUpgradeAuthorization(handler http.Handler, actor string, source machines.UpgradeAuthorizationSource) error {
	h, ok := handler.(*Handler)
	if !ok || h == nil || !h.secure || h.service == nil || !h.machines.SharesDatabase(h.service.Database()) {
		return machines.ErrInvalid
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.upgradeAuthorizer != nil {
		return machines.ErrInvalid
	}
	issuer, err := h.machines.NewUpgradeAuthorizer(actor, h.policy.MaxAuthAge(), source)
	if err != nil {
		return err
	}
	h.upgradeAuthorizer = issuer
	return nil
}

func (h *Handler) upgradeAuthorizationRequest(w http.ResponseWriter, r *http.Request, p auth.Principal) bool {
	path, ok := strings.CutPrefix(r.URL.Path, "/v1/nodes/")
	node, suffix := strings.CutSuffix(path, "/upgrade-authorize")
	if !ok || !suffix {
		return false
	}
	if node == "" || strings.Contains(node, "/") || r.URL.RawPath != "" {
		failure(w, 404, "not_found")
		return true
	}
	if r.Method != http.MethodPost {
		failure(w, 405, "method_not_allowed")
		return true
	}
	if !p.User.PlatformAdmin || p.SessionID == "" || p.User.ID == "" || !time.Now().Before(p.ExpiresAt) {
		failure(w, 403, "forbidden")
		return true
	}
	body, ok := readUpgradeBody(w, r)
	if !ok {
		return true
	}
	req, ok := machines.ParseUpgradeAuthorization(node, body)
	if !ok {
		failure(w, 400, "invalid_request")
		return true
	}
	h.mu.Lock()
	issuer := h.upgradeAuthorizer
	h.mu.Unlock()
	if issuer == nil {
		failure(w, 404, "not_found")
		return true
	}
	raw, err := issuer.Authorize(r.Context(), p, req)
	switch {
	case errors.Is(err, machines.ErrUnauthorized):
		machineError(w, machines.ErrUnauthorized)
	case errors.Is(err, machines.ErrInvalid):
		machineError(w, machines.ErrInvalid)
	case errors.Is(err, machines.ErrConflict):
		machineError(w, machines.ErrConflict)
	case err != nil || len(raw) == 0 || r.Context().Err() != nil:
		failure(w, 503, "temporarily_unavailable")
	default:
		// Encode adds a newline. Return only the exact committed envelope.
		// A short write must never initiate an automatic issuance retry.
		w.Header().Set("Content-Type", "application/json")
		w.Write(raw)
	}
	return true
}
