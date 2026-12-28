package nodeclient

import (
	"context"
	"encoding/json"
	"os"

	"github.com/shapehost/shapebox/internal/upgradegrant"
	"golang.org/x/sys/unix"
)

// OpenService selects either a terminal marker on restart or the pending
// pair that must first pass the startup exchange. An ordinary client never
// discovers a new upgrade by observing a file appear.
type terminalSource struct {
	root, marker unix.Stat_t
	node         string
	pair         upgradegrant.Pending
	released     upgradegrant.HeartbeatAck
	report       upgradegrant.Terminal
}

func (c *Client) releaseTerminal(ack upgradegrant.HeartbeatAck) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.terminalSource
	if s == nil || !ack.Valid() || c.serviceUpgradePending || c.revoked || c.lock == nil ||
		s.released.Valid() || ack.Pending != s.pair || ack.Node != s.node || ack.Node != c.state.NodeID ||
		ack.Sequence != c.state.Sequence || ack.Invocation != os.Getenv("INVOCATION_ID") {
		return false
	}
	s.released = ack
	return true
}

func (c *Client) addTerminalReport(ctx context.Context, node string, sequence int64, caps map[string]any) {
	c.mu.Lock()
	if c.terminalSource == nil || c.revoked || c.serviceUpgradePending || c.terminalSource.node != node {
		c.mu.Unlock()
		return
	}
	s := *c.terminalSource
	c.mu.Unlock()
	if ctx.Err() != nil || !s.report.Valid() && !s.released.Valid() {
		return
	}
	root, err := openStateRoot(c.cfg.StateDirectory)
	if err != nil {
		return
	}
	defer root.Close()
	st, err := journalStat(root)
	if err != nil || st.Dev != s.root.Dev || st.Ino != s.root.Ino || int(st.Uid) != os.Geteuid() || int(st.Gid) != os.Getegid() || st.Uid != s.root.Uid || st.Gid != s.root.Gid {
		return
	}
	d := upgradeAckTarget{root, st.Uid, st.Gid}
	if !d.absent(upgradeAckTemp) || !d.locked(c, s.released.Invocation) {
		return
	}
	marker, stamp := d.openRecord(ServiceUpgradePendingFile)
	if marker == nil {
		return
	}
	defer marker.Close()
	raw, ok := d.read(ServiceUpgradePendingFile, marker, stamp)
	report, valid := upgradegrant.ParseTerminal(raw)
	if !ok || !valid {
		return
	}
	if s.report.Valid() {
		if report != s.report || stamp.Dev != s.marker.Dev || stamp.Ino != s.marker.Ino || stamp.Ctim != s.marker.Ctim {
			return
		}
	} else if report.Pending() != s.pair || stamp.Dev == s.marker.Dev && stamp.Ino == s.marker.Ino {
		return
	}
	if !s.released.Valid() {
		if !d.absent(upgradeAckName) {
			return
		}
	} else {
		// During live delivery the installer can still retain the first ack.
		if !d.absent(upgradeAckName) {
			f, ackStamp := d.openRecord(upgradeAckName)
			if f == nil {
				return
			}
			defer f.Close()
			b, ok := d.read(upgradeAckName, f, ackStamp)
			ack, valid := upgradegrant.ParseHeartbeatAck(b)
			if !ok || !valid || ack != s.released {
				return
			}
		}
	}
	end, err := journalStat(root)
	if err != nil || end.Ctim != st.Ctim || !d.locked(c, s.released.Invocation) {
		return
	}
	if _, ok := d.read(ServiceUpgradePendingFile, marker, stamp); !ok {
		return
	}
	// Serialize with future heartbeats under heartbeatMu. Once observed,
	// only this terminal record can be retried during this invocation.
	if !s.report.Valid() {
		c.mu.Lock()
		c.terminalSource.report = report
		c.terminalSource.marker = stamp
		c.mu.Unlock()
	}
	// An optional comparison must never crowd out the liveness request.
	caps["service_upgrade"] = report
	body, err := json.Marshal(map[string]any{"sequence": sequence, "capabilities": caps})
	if err != nil || len(body) > 16<<10 {
		delete(caps, "service_upgrade")
	}
}
