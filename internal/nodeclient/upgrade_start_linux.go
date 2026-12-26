package nodeclient

import (
	"bytes"
	"context"
	"encoding/json"
	"math"
	"net"
	"os"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
	"golang.org/x/sys/unix"
)

// startUpgrade is only for explicit controlled startup, after opening the
// enrolled client and before any workers, rotation or ordinary heartbeats.
// The marker locates the installer. It cannot authorize the heartbeat.
// Never fall back to ordinary startup on an uncertain exchange.
func (c *Client) startUpgrade(ctx context.Context) error {
	if c == nil {
		return errUpgradeAck
	}
	root, err := openStateRoot(c.cfg.StateDirectory)
	if err != nil {
		return errUpgradeAck
	}
	defer root.Close()
	dial := func(step context.Context, p upgradegrant.Pending) (*net.UnixConn, upgradegrant.HeartbeatAck, error) {
		c.mu.Lock()
		source := c.terminalSource
		c.mu.Unlock()
		st, e := journalStat(root)
		if source == nil || p != source.pair || e != nil || st.Dev != source.root.Dev || st.Ino != source.root.Ino {
			return nil, upgradegrant.HeartbeatAck{}, errUpgradeAck
		}
		return upgradegrant.DialStart(step, p)
	}
	return (upgradeAckTarget{root, 61002, 61002}).start(ctx, c, dial, c.firstUpgradeHeartbeat)
}

func (d upgradeAckTarget) start(ctx context.Context, c *Client,
	dial func(context.Context, upgradegrant.Pending) (*net.UnixConn, upgradegrant.HeartbeatAck, error),
	heartbeat func(context.Context, *os.File, upgradegrant.HeartbeatAck, *net.UnixConn) error) error {
	if ctx == nil || ctx.Err() != nil || c == nil || d.state == nil || dial == nil || heartbeat == nil || os.Geteuid() != int(d.uid) || os.Getegid() != int(d.gid) {
		return errUpgradeAck
	}
	deadline, bounded := ctx.Deadline()
	if !bounded || !time.Now().Before(deadline) {
		return errUpgradeAck
	}
	root, err := journalStat(d.state)
	if err != nil || root.Mode != unix.S_IFDIR|0700 || root.Uid != d.uid || root.Gid != d.gid || root.Nlink == 0 ||
		!d.absent(upgradeAckName) || !d.absent(upgradeAckTemp) || !d.absent(revocationFile) {
		return errUpgradeAck
	}
	marker, stamp := d.openRecord(ServiceUpgradePendingFile)
	if marker == nil {
		return errUpgradeAck
	}
	defer marker.Close()
	first, ok := d.read(ServiceUpgradePendingFile, marker, stamp)
	pending, valid := upgradegrant.ParsePending(first)
	if !ok || !valid {
		return errUpgradeAck
	}
	identity, saved := d.openRecord(upgradeIdentityName)
	if identity == nil {
		return errUpgradeAck
	}
	defer identity.Close()
	invocation := os.Getenv("INVOCATION_ID")
	if invocation == "" {
		return errUpgradeAck
	}

	// Pin the original saved identity across the blocking grant read. The
	// first heartbeat deliberately replaces this file to consume its sequence.
	matches := func(ack *upgradegrant.HeartbeatAck) bool {
		raw, ok := d.read(upgradeIdentityName, identity, saved)
		defer clear(raw)
		if !ok {
			return false
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.lock == nil || c.revoked || c.unconfirmed != nil || c.state.NodeID == "" || len(c.state.CertificatePEM) == 0 || len(c.state.KeyPEM) == 0 || c.state.Sequence < 0 || c.state.Sequence == math.MaxInt64 {
			return false
		}
		if ack != nil && (ack.Node != c.state.NodeID || ack.Sequence != c.state.Sequence+1) {
			return false
		}
		canonical, err := json.Marshal(c.state)
		defer clear(canonical)
		return err == nil && bytes.Equal(raw, canonical)
	}
	if !matches(nil) || ctx.Err() != nil {
		return errUpgradeAck
	}
	conn, ack, err := dial(ctx, pending)
	if conn != nil {
		defer conn.Close()
	}
	if err != nil || conn == nil || ack.Pending != pending || ack.Invocation != invocation || !d.ready(ctx, c, ack) || !matches(&ack) {
		return errUpgradeAck
	}
	current, ok := d.read(ServiceUpgradePendingFile, marker, stamp)
	end, err := journalStat(d.state)
	if !ok || !bytes.Equal(first, current) || err != nil || end.Ctim != root.Ctim || !d.absent(upgradeAckName) || !d.absent(upgradeAckTemp) || !d.ready(ctx, c, ack) {
		return errUpgradeAck
	}
	return heartbeat(ctx, d.state, ack, conn)
}

// StartServiceUpgrade consumes the controlled startup selected by OpenService.
// Even a failed exchange requires recovery, never a second heartbeat.
func (c *Client) StartServiceUpgrade(ctx context.Context) error {
	if c == nil {
		return errUpgradeAck
	}
	c.mu.Lock()
	pending, rollback := c.serviceUpgradePending, c.rollbackSelected
	c.rollbackSelected = false
	c.serviceUpgradePending = false
	c.mu.Unlock()
	if rollback && !pending {
		return c.Heartbeat(ctx)
	}
	if !pending || rollback {
		return errUpgradeAck
	}
	return c.startUpgrade(ctx)
}
