package nodeclient

import (
	"context"
	"crypto/sha256"
	jsonv2 "encoding/json/v2"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// A hold is installed before exposing a client to the service loop.
// No registration or release authority comes from the heartbeat reply.
type rollbackHold struct {
	registration upgradegrant.RollbackHeartbeatRegistration
	invocation   string
	release      func(context.Context, func() error) error
	attempted    bool
	selected     func() bool
	connect      func(context.Context) (func(context.Context, func() error) error, func(), error)
}

func (h *rollbackHold) valid(ctx context.Context, c *Client) bool {
	if ctx == nil || ctx.Err() != nil || (h.release == nil && h.connect == nil) || (h.selected != nil && !h.selected()) || !h.registration.Valid() || !upgradegrant.ValidServiceInvocation(h.invocation) {
		return false
	}
	deadline, ok := ctx.Deadline()
	now := time.Now()
	r := h.registration
	return ok && now.Before(deadline) && !deadline.After(now.Add(180*time.Second)) && !now.Before(r.RollbackIntent) && now.Before(r.Expires) && c.restartIntact(ctx, r.Node, r.Sequence-1, h.invocation)
}

func (h *rollbackHold) matchesLocked(c *Client) bool {
	r := h.registration
	leaf, err := installedLeaf(c.state.CertificatePEM)
	return err == nil && leaf != nil && sha256.Sum256(leaf.Raw) == r.Certificate && r.Expires.Equal(leaf.NotAfter) && !time.Now().Before(leaf.NotBefore) && c.state.NodeID == r.Node && c.state.Sequence == r.Sequence-1 && c.cfg.ExpectedNodeID == r.Node && c.cfg.AutoQualification && c.cfg.HelperSocket != "" && c.generationProbe != nil && c.qualificationSmoke != nil
}

func (h *rollbackHold) intact(ctx context.Context, c *Client) error {
	if err := h.restartIntact(ctx, c); err != nil {
		return err
	}
	if h.selected != nil && !h.selected() {
		return errUpgradeHeartbeat
	}
	return nil
}

func (h *rollbackHold) restartIntact(ctx context.Context, c *Client) error {
	r := h.registration
	if !c.restartIntact(ctx, r.Node, r.Sequence, h.invocation) || time.Now().Before(r.RollbackIntent) || !time.Now().Before(r.Expires) {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.revoked {
			return ErrNodeRevoked
		}
		return errUpgradeHeartbeat
	}
	return nil
}

func (h *rollbackHold) decode(raw []byte, result *heartbeatResponse) bool {
	fields, ok := upgradeHeartbeatFields(raw, "id", "state", "sequence", "linux_smoke_current", "capabilities")
	if !ok || jsonv2.Unmarshal(raw, result) != nil {
		return false
	}
	generation, invocation, ok := upgradegrant.ParseRollbackCapabilities(fields["capabilities"])
	return ok && generation == h.registration.Generation && invocation == h.invocation
}
