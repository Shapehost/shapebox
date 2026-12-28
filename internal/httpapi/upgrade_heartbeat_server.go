package httpapi

import (
	"errors"
	"net/http"
	"time"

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
	offer, err := EnableUpgradeHeartbeatReviews(handler)
	if err != nil || offer(reviewer) != nil {
		return nil, errUpgradeReviewUnavailable
	}
	return handler, nil
}

const heartbeatCapacity = 64

var errUpgradeReviewUnavailable = errors.New("upgrade heartbeat review unavailable")

// EnableUpgradeHeartbeatReviews attaches an initially empty registry to
// the existing HTTPS handler before serving. Only the trusted in-process
// supervisor receives the offer function. No HTTP request can add a review.
func EnableUpgradeHeartbeatReviews(handler http.Handler) (func(machines.UpgradeHeartbeatReviewer) error, error) {
	h, ok := handler.(*Handler)
	if !ok || h == nil || !h.secure || h.service == nil || !h.machines.SharesDatabase(h.service.Database()) {
		return nil, errUpgradeReviewUnavailable
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.upgradeHeartbeats != nil {
		return nil, errUpgradeReviewUnavailable
	}
	store, db := h.machines, h.service.Database()
	b := &heartbeatRegistry{
		offers:       make(map[string]machines.UpgradeHeartbeatReviewer),
		reviewedNode: func(r machines.UpgradeHeartbeatReviewer) string { return r.ReviewedNode(store, db) },
	}
	h.upgradeHeartbeats = b
	return b.offer, nil
}

// The offer and registration paths share a lock. Count a reservation
// only once while its database transaction is running. An active poll
// retains its node even after the registration review has been consumed.
func (b *heartbeatRegistry) offer(r machines.UpgradeHeartbeatReviewer) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	node := b.reviewedNode(r)
	if node == "" {
		return errUpgradeReviewUnavailable
	}
	now := time.Now()
	for key, existing := range b.offers {
		if b.reviewedNode(existing) == "" {
			delete(b.offers, key)
			continue
		}
		if key == node {
			return errUpgradeReviewUnavailable
		}
	}
	occupied := 0
	for id, s := range b.slots {
		if !s.busy && !now.Before(s.until) {
			delete(b.slots, id)
			continue
		}
		key := s.registration.Node()
		if key == node {
			return errUpgradeReviewUnavailable
		}
		if _, offered := b.offers[key]; !offered {
			occupied++
		}
	}
	if occupied+len(b.offers) >= heartbeatCapacity {
		return errUpgradeReviewUnavailable
	}
	b.offers[node] = r
	return nil
}
