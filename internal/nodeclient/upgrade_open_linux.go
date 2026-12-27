package nodeclient

import (
	"bytes"
	"context"
	"encoding/json"

	"os"

	"github.com/shapehost/shapebox/internal/fsidentity"
	"github.com/shapehost/shapebox/internal/upgradegrant"
	"golang.org/x/sys/unix"
)

// OpenService selects startup under the installed service's state lock.
// A pending upgrade or a root-owned rollback selector permits one channel attempt.
// It never authorizes enrollment, identity repair, rotation or a heartbeat.
func OpenService(cfg Config) (*Client, bool, error) {
	selector, err := upgradegrant.ReadRollbackSelector()
	if err != nil {
		return nil, false, errUpgradeAck
	}
	if selector == nil {
		client, controlled, err := openService(cfg, 61002, 61002, openClient)
		if err != nil {
			return nil, false, err
		}
		if again, err := upgradegrant.ReadRollbackSelector(); err != nil || again != nil {
			client.Close()
			return nil, false, errUpgradeAck
		}
		return client, controlled, nil
	}
	r := selector.Registration()
	hold := &rollbackHold{registration: r, invocation: os.Getenv("INVOCATION_ID"), selected: selector.Intact}
	hold.connect = func(ctx context.Context) (func(context.Context, func() error) error, func(), error) {
		peer, err := upgradegrant.DialRollback(ctx, r, hold.invocation)
		if err != nil {
			return nil, nil, err
		}
		return peer.AwaitRelease, func() { peer.Close() }, nil
	}
	return openSelectedService(cfg, 61002, 61002, openClient, hold)
}

func openService(cfg Config, uid, gid uint32, open func(Config, bool, *os.File, bool) (*Client, error)) (*Client, bool, error) {
	return openSelectedService(cfg, uid, gid, open, nil)
}

func openSelectedService(cfg Config, uid, gid uint32, open func(Config, bool, *os.File, bool) (*Client, error), hold *rollbackHold) (*Client, bool, error) {
	if err := cfg.Validate(); err != nil {
		return nil, false, err
	}
	root, err := pinStateRoot(cfg.StateDirectory)
	if err != nil {
		return nil, false, err
	}
	defer root.Close()
	d := upgradeAckTarget{root, uid, gid}
	initial, err := journalStat(root)
	if err != nil || initial.Mode != unix.S_IFDIR|0700 || initial.Uid != uid || initial.Gid != gid || initial.Nlink == 0 || os.Geteuid() != int(uid) || os.Getegid() != int(gid) {
		return nil, false, errUpgradeAck
	}
	if revoked, err := readRevocationMarkerAt(root); err != nil {
		return nil, false, err
	} else if revoked != nil {
		return nil, false, ErrNodeRevoked
	}
	if !d.absent(upgradeAckName) || !d.absent(upgradeAckTemp) {
		return nil, false, errUpgradeAck
	}
	var pending bool
	var source *terminalSource
	markerOK := func() bool { return d.absent(ServiceUpgradePendingFile) }
	if !d.absent(ServiceUpgradePendingFile) {
		marker, stamp := d.openRecord(ServiceUpgradePendingFile)
		if marker == nil {
			return nil, false, errUpgradeAck
		}
		defer marker.Close()
		raw, ok := d.read(ServiceUpgradePendingFile, marker, stamp)
		if !ok {
			return nil, false, errUpgradeAck
		}
		source = &terminalSource{root: initial, marker: stamp}
		source.pair, pending = upgradegrant.ParsePending(raw)
		if !pending {
			source.report, ok = upgradegrant.ParseTerminal(raw)
			if !ok {
				return nil, false, errUpgradeAck
			}
		}
		markerOK = func() bool {
			current, ok := d.read(ServiceUpgradePendingFile, marker, stamp)
			return ok && bytes.Equal(current, raw)
		}
	}
	if hold != nil && (source != nil || hold.selected == nil || !hold.selected() || !hold.registration.Valid() || !upgradegrant.ValidServiceInvocation(hold.invocation)) {
		return nil, false, errUpgradeAck
	}
	controlled := pending || hold != nil
	var identity *os.File
	var saved, lock unix.Stat_t
	if controlled {
		if !validNodeID(cfg.ExpectedNodeID) {
			return nil, false, errUpgradeAck
		}
		identity, saved = d.openRecord(upgradeIdentityName)
		if identity == nil {
			return nil, false, errUpgradeAck
		}
		defer identity.Close()
		lock, err = lstatJournalAt(root, "lock")
		if err != nil || lock.Mode != unix.S_IFREG|0600 || lock.Uid != uid || lock.Gid != gid || lock.Size != 0 || lock.Nlink != 1 {
			return nil, false, errUpgradeAck
		}
	}
	client, err := open(cfg, false, root, controlled)
	if err != nil {
		return nil, false, err
	}
	refuse := func() (*Client, bool, error) { client.Close(); return nil, false, errUpgradeAck }
	if controlled {
		held, e := journalStat(client.lock)
		if e != nil || held.Dev != lock.Dev || held.Ino != lock.Ino || held.Ctim != lock.Ctim || !fsidentity.ExclusiveFlockHeld(int(client.lock.Fd()), held.Ino) {
			return refuse()
		}
		raw, ok := d.read(upgradeIdentityName, identity, saved)
		defer clear(raw)
		canonical, e := json.Marshal(client.state)
		defer clear(canonical)
		if !ok || e != nil || !bytes.Equal(raw, canonical) {
			return refuse()
		}
		sequence, certificate, expires, ok := ReviewUpgradeIdentity(raw, client.nodeCA, cfg.ExpectedNodeID, cfg.ServerURL, client.state.ServerCAHash)
		if !ok || hold != nil && (hold.registration.Certificate != certificate || !hold.registration.Expires.Equal(expires) || hold.registration.Sequence != sequence+1 || hold.registration.Node != cfg.ExpectedNodeID) {
			return refuse()
		}
	}
	current, err := openStateRoot(cfg.StateDirectory)
	if err != nil {
		return refuse()
	}
	defer current.Close()
	end, err := journalStat(current)
	if err != nil || initial.Dev != end.Dev || initial.Ino != end.Ino || controlled && initial.Ctim != end.Ctim || !markerOK() || !d.absent(upgradeAckName) || !d.absent(upgradeAckTemp) {
		return refuse()
	}
	if err := client.checkRevocationMarkerAt(root); err != nil {
		client.Close()
		return nil, false, err
	}
	if source != nil && client.state.NodeID != "" && len(client.state.CertificatePEM) > 0 {
		source.node = client.state.NodeID
		client.terminalSource = source
	}
	if source == nil && client.state.NodeID == cfg.ExpectedNodeID && validNodeID(cfg.ExpectedNodeID) && len(client.state.CertificatePEM) > 0 {
		id := os.Getenv("INVOCATION_ID")
		if upgradegrant.ValidServiceInvocation(id) {
			client.restartSource = &restartSource{initial, client.state.NodeID, id, client.state.Sequence, client.upgradeHeartbeatIdentityLocked()}
		}
	}
	client.serviceUpgradePending = pending
	if hold != nil {
		if client.restartSource == nil || client.restartSource.invocation != hold.invocation || !hold.selected() {
			return refuse()
		}
		client.rollbackHold = hold
		client.rollbackSelected = true
	}
	return client, controlled, nil
}

// Use the same inode, owner, mode and link checks as terminal reporting.
// Failure after observing the marker defers the raise until a fresh check.
func readFloorTerminal(root *os.File) ([]byte, bool) {
	d := upgradeAckTarget{root, uint32(os.Geteuid()), uint32(os.Getegid())}
	f, stamp := d.openRecord(ServiceUpgradePendingFile)
	if f == nil {
		return nil, false
	}
	defer f.Close()
	return d.read(ServiceUpgradePendingFile, f, stamp)
}
