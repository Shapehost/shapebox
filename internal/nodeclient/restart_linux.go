package nodeclient

import (
	"context"
	"encoding/json"
	"os"

	"golang.org/x/sys/unix"
)

// Only an enrolled, marker-free installed startup can supply this observation.
// It does not imply a rollback. A coordinator must already have registered
// the expected heartbeat before dispatch and must observe the restart itself.
type restartSource struct {
	root             unix.Stat_t
	node, invocation string
	baseline         int64
	identity         upgradeHeartbeatIdentity
}

func (c *Client) addRestartObservation(ctx context.Context, node string, sequence int64, generation string, caps map[string]any) {
	s := c.restartSource
	if s == nil || generation == "" || node != s.node || sequence <= 0 || sequence-1 != s.baseline || ctx.Err() != nil {
		return
	}
	if _, exists := caps["service_upgrade"]; exists {
		return
	}
	root, err := openStateRoot(c.cfg.StateDirectory)
	if err != nil {
		return
	}
	defer root.Close()
	st, err := journalStat(root)
	if err != nil || st.Dev != s.root.Dev || st.Ino != s.root.Ino || int(s.root.Uid) != os.Geteuid() || int(s.root.Gid) != os.Getegid() {
		return
	}
	d := upgradeAckTarget{root, s.root.Uid, s.root.Gid}
	if !d.locked(c, s.invocation) || !d.absent(ServiceUpgradePendingFile) || !d.absent(upgradeAckName) || !d.absent(upgradeAckTemp) {
		return
	}
	end, err := journalStat(root)
	if err != nil || st.Ctim != end.Ctim || !d.locked(c, s.invocation) {
		return
	}
	c.mu.Lock()
	if c.lock == nil || c.revoked || c.serviceUpgradePending || c.terminalSource != nil || c.state.NodeID != node || c.state.Sequence != sequence || c.unconfirmed != nil || c.upgradeHeartbeatIdentityLocked() != s.identity || ctx.Err() != nil {
		c.mu.Unlock()
		return
	}
	c.mu.Unlock()
	// An optional restart observation must never crowd out liveness.
	caps["service_invocation_id"] = s.invocation
	body, err := json.Marshal(map[string]any{"sequence": sequence, "capabilities": caps})
	if err != nil || len(body) > 16<<10 {
		delete(caps, "service_invocation_id")
	}
}
