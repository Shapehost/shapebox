package nodeclient

import (
	"context"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// HeartbeatWithUpgradeSettlement sends one ordinary authenticated heartbeat.
// The bool reports whether that response explicitly confirmed the completed
// report from the installed service. Missing or ambiguous evidence leaves
// the heartbeat result unchanged. As with Heartbeat, HeartbeatAccepted(err)
// means qualification was deferred after acceptance. No result authorizes
// marker removal, first settlement or readiness.
func (c *Client) HeartbeatWithUpgradeSettlement(ctx context.Context) (upgradegrant.SettlementAck, bool, error) {
	var read upgradeSettlementRead
	err := c.sendHeartbeat(ctx, nil, &read)
	return read.ack, read.ack.Node != "", err
}

// One call only. Neither the expected report nor the acknowledgement is
// caller supplied or cached across heartbeat sequences.
type upgradeSettlementRead struct {
	submitted upgradegrant.Terminal
	ack       upgradegrant.SettlementAck
}

func (r *upgradeSettlementRead) capture(caps map[string]any) bool {
	r.submitted, _ = caps["service_upgrade"].(upgradegrant.Terminal)
	return r.submitted.Valid()
}

// The inventory must echo this request, but cannot provide the independent
// top-level acknowledgement. Check for duplicate names throughout
// the original response and for aliases of the fields used for acceptance.
func (r *upgradeSettlementRead) decode(raw []byte, node string, sequence int64, generation string) (upgradegrant.SettlementAck, bool) {
	ack := upgradegrant.SettlementAck{Node: node, Report: r.submitted}
	if !ack.MatchesHeartbeat(raw, sequence, generation) {
		return upgradegrant.SettlementAck{}, false
	}
	return ack, true
}

// Still under heartbeatMu, after the POST and any qualification work.
// Reuse the installed source's descriptor, ownership and lock checks. A
// replacement with identical bytes cannot confirm the marker we reported.
func (r *upgradeSettlementRead) confirm(ctx context.Context, c *Client, identity upgradeHeartbeatIdentity, node string, sequence int64, generation string, raw []byte) {
	ack, ok := r.decode(raw, node, sequence, generation)
	if !ok {
		return
	}
	current := make(map[string]any)
	c.addTerminalReport(ctx, node, sequence, current)
	if current["service_upgrade"] == r.submitted && c.checkHeartbeatIdentity(ctx, identity, node, sequence) == nil {
		r.ack = ack
	}
}
