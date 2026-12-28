package nodeclient

import (
	"bytes"
	"encoding/json"

	"os"

	"github.com/shapehost/shapebox/internal/fsidentity"
	"github.com/shapehost/shapebox/internal/upgradegrant"
	"golang.org/x/sys/unix"
)

// OpenService selects startup under the installed service's state lock.
// A pending record permits only a single attempt at the installer channel.
// It never authorizes enrollment, identity repair, rotation or a heartbeat.
func OpenService(cfg Config) (*Client, bool, error) {
	return openService(cfg, 61002, 61002, openClient)
}

func openService(cfg Config, uid, gid uint32, open func(Config, bool, *os.File, bool) (*Client, error)) (*Client, bool, error) {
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
	var identity *os.File
	var saved, lock unix.Stat_t
	if pending {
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
	client, err := open(cfg, false, root, pending)
	if err != nil {
		return nil, false, err
	}
	refuse := func() (*Client, bool, error) { client.Close(); return nil, false, errUpgradeAck }
	if pending {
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
		if _, _, _, ok := ReviewUpgradeIdentity(raw, client.nodeCA, cfg.ExpectedNodeID, cfg.ServerURL, client.state.ServerCAHash); !ok {
			return refuse()
		}
	}
	current, err := openStateRoot(cfg.StateDirectory)
	if err != nil {
		return refuse()
	}
	defer current.Close()
	end, err := journalStat(current)
	if err != nil || initial.Dev != end.Dev || initial.Ino != end.Ino || pending && initial.Ctim != end.Ctim || !markerOK() || !d.absent(upgradeAckName) || !d.absent(upgradeAckTemp) {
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
	client.serviceUpgradePending = pending
	return client, pending, nil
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
