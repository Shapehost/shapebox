package nodeclient

import (
	"context"
	"crypto/sha256"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"strings"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Only the private first-heartbeat path supplies a pending upgrade. Neither
// the invocation nor any publication path comes from the control plane.
type upgradeHeartbeat struct {
	expected  upgradegrant.HeartbeatAck
	preflight func(context.Context) bool
	publish   func(context.Context, upgradegrant.HeartbeatAck, func() error) error
	confirm   func(context.Context, func() error) error
}

var errUpgradeHeartbeat = errors.New("first upgrade heartbeat could not be confirmed")

type heartbeatResponse struct {
	LinuxSmokeCurrent bool   `json:"linux_smoke_current"`
	ID                string `json:"id"`
	State             string `json:"state"`
	Sequence          int64  `json:"sequence"`
}

type upgradeHeartbeatIdentity struct {
	certificate, key [32]byte
}

func (c *Client) upgradeHeartbeatIdentityLocked() upgradeHeartbeatIdentity {
	return upgradeHeartbeatIdentity{sha256.Sum256(c.state.CertificatePEM), sha256.Sum256(c.state.KeyPEM)}
}

// heartbeatMu serializes sequence use but does not prevent revocation or
// rotation. Recheck after the probe and POST, then on both sides of
// acknowledgement publication using the same pre-request identity.
// Neither the network call nor publication runs under mu.
func (c *Client) checkUpgradeHeartbeat(ctx context.Context, identity upgradeHeartbeatIdentity, upgrade *upgradeHeartbeat) error {
	return c.checkHeartbeatIdentity(ctx, identity, upgrade.expected.Node, upgrade.expected.Sequence)
}

func (c *Client) checkHeartbeatIdentity(ctx context.Context, identity upgradeHeartbeatIdentity, node string, sequence int64) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.revoked {
		return ErrNodeRevoked
	}
	if ctx.Err() != nil || c.lock == nil || c.unconfirmed != nil || c.state.NodeID != node ||
		c.state.Sequence != sequence || c.upgradeHeartbeatIdentityLocked() != identity {
		return errUpgradeHeartbeat
	}
	return nil
}

// Preserve revocation even when the publisher also reports an uncertain write.
func (u upgradeHeartbeat) publishChecked(ctx context.Context, checkIdentity func() error) error {
	if err := checkIdentity(); err != nil {
		return err
	}
	publishErr := u.publish(ctx, u.expected, checkIdentity)
	if err := checkIdentity(); err != nil {
		return err
	}
	if publishErr != nil {
		return errUpgradeHeartbeat
	}
	// Report the completed publication before independent qualification.
	// No identity lock spans the send, and a lost reply is never retried.
	if u.confirm != nil {
		if err := u.confirm(ctx, checkIdentity); err != nil {
			if identityErr := checkIdentity(); identityErr != nil {
				return identityErr
			}
			return errUpgradeHeartbeat
		}
	}
	return nil
}

// Allow unrelated inventory and capability fields, but never a second
// spelling of a field used for acceptance, even beside its canonical name.
func upgradeHeartbeatFields(raw []byte, names ...string) (map[string]jsontext.Value, bool) {
	var fields map[string]jsontext.Value
	if jsonv2.Unmarshal(raw, &fields) != nil || fields == nil {
		return nil, false
	}
	normalize := strings.NewReplacer("_", "", "-", "")
	for k := range fields {
		for _, name := range names {
			if k != name && strings.EqualFold(normalize.Replace(k), normalize.Replace(name)) {
				return nil, false
			}
		}
	}
	return fields, true
}

// The control plane returns the committed node inventory. Check the
// generation and pending pair that came back, not just what we sent.
func (u upgradeHeartbeat) decode(raw []byte, result *heartbeatResponse) bool {
	if !jsontext.Value(raw).IsValid() {
		return false
	}
	fields, ok := upgradeHeartbeatFields(raw, "id", "state", "sequence", "linux_smoke_current", "capabilities")
	if !ok || jsonv2.Unmarshal(raw, result) != nil {
		return false
	}
	return u.expected.Pending.MatchesCapabilities(fields["capabilities"], u.expected.Generation)
}
