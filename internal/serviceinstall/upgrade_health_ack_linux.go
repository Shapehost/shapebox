package serviceinstall

import (
	"bytes"
	"context"
	"os"
	"runtime"

	"github.com/shapehost/shapebox/internal/upgradegrant"
	"golang.org/x/sys/unix"
)

const nodeHealthAckName = "service-upgrade-ack.json"

type nodeHealthFiles struct {
	marker, ack *upgradeReportMarker
}

func (f nodeHealthFiles) close() {
	f.ack.close()
	f.marker.close()
}

// A torn publication may follow an accepted heartbeat. Never use a
// temporary file as proof or repair a missing record during inspection.
func openNodeHealthFiles(data *os.File, expected upgradegrant.HeartbeatAck) (nodeHealthFiles, error) {
	var zero nodeHealthFiles
	marker, err := openUpgradeReportMarker(data)
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	ack, err := openUpgradeAgentRecord(data, nodeHealthAckName)
	if err != nil {
		marker.close()
		return zero, ErrRecoveryRequired
	}
	pair := nodeHealthFiles{marker, ack}
	pending, ok := upgradegrant.ParsePending(marker.raw)
	got, complete := upgradegrant.ParseHeartbeatAck(ack.raw)
	var temp unix.Stat_t
	err = unix.Fstatat(int(ack.state.Fd()), nodeHealthAckName+".tmp", &temp, unix.AT_SYMLINK_NOFOLLOW)
	runtime.KeepAlive(ack.state)
	if !ok || pending != expected.Pending || !complete || got != expected || ack.stateStamp != marker.stateStamp || err != unix.ENOENT {
		pair.close()
		return zero, ErrRecoveryRequired
	}
	return pair, nil
}

// The caller supplies the first expected sequence independently of the
// agent files. Pin both descriptors across the entire live observation.
func verifyNodeHealthAck(ctx context.Context, data *os.File, expected upgradegrant.HeartbeatAck, inspect func(context.Context) error) error {
	if upgradeReviewExpired(ctx) || data == nil || !expected.Valid() || inspect == nil {
		return ErrRecoveryRequired
	}
	root, err := lockedUpgradeDataStamp(data)
	if err != nil {
		return ErrRecoveryRequired
	}
	before, err := openNodeHealthFiles(data, expected)
	if err != nil {
		return ErrRecoveryRequired
	}
	defer before.close()
	if upgradeReviewExpired(ctx) || inspect(ctx) != nil || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	after, err := openNodeHealthFiles(data, expected)
	if err != nil {
		return ErrRecoveryRequired
	}
	defer after.close()
	end, err := lockedUpgradeDataStamp(data)
	if err != nil || end != root || before.marker.stateStamp != after.marker.stateStamp ||
		before.marker.fileStamp != after.marker.fileStamp || before.ack.fileStamp != after.ack.fileStamp ||
		!bytes.Equal(before.marker.raw, after.marker.raw) || !bytes.Equal(before.ack.raw, after.ack.raw) || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	return nil
}
