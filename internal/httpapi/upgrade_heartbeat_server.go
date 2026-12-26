package httpapi

import (
	"errors"
	"net/http"

	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/machines"
)

// NewWithUpgradeHeartbeat enables one independently reviewed attempt on the
// TLS operator handler. The enrolled node continues to use its existing
// listener. Copies of reviewer share one claim and the original deadline.
func NewWithUpgradeHeartbeat(service *auth.Service, cfg config.Config, store *machines.Store, reviewer machines.UpgradeHeartbeatReviewer) (http.Handler, error) {
	handler, err := NewWithMachines(service, cfg, nil, store)
	if err != nil {
		return nil, err
	}
	h := handler.(*Handler)
	if !h.secure || !reviewer.ReadyFor(store, service.Database()) {
		return nil, errors.New("upgrade heartbeat requires TLS and a live review for this database")
	}
	h.upgradeHeartbeats = &heartbeatRegistry{reviewer: reviewer}
	return h, nil
}
