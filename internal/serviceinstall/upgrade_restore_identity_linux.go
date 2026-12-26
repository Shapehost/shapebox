package serviceinstall

import (
	"bytes"
	"context"
	"os"
	"runtime"
	"time"

	"github.com/shapehost/shapebox/internal/nodeclient"
	"github.com/shapehost/shapebox/internal/nodepki"
	"github.com/shapehost/shapebox/internal/upgradegrant"
	"golang.org/x/sys/unix"
)

// The running agent owns its lock. Keep the stopped identity descriptors
// open and retain DATA throughout. Sample before authorizing the POST and
// after independent confirmation, never during the agent's atomic rename.
func checkRestoredIdentity(ctx context.Context, data *os.File, pins upgradeStartPins, original *upgradeReportMarker, registration upgradegrant.RollbackHeartbeatRegistration, posted bool) error {
	if upgradeReviewExpired(ctx) || data == nil || original == nil || original.state == nil || original.file == nil ||
		original.file.Name() != upgradeIdentityName || !registration.Valid() || registration.Node != pins.node ||
		registration.Certificate != pins.certificate || !registration.Expires.Equal(pins.expires) ||
		registration.Binding.PlanSHA256 != pins.pending.Plan || registration.Binding.AuthorizationSHA256 != pins.pending.Authorization ||
		len(pins.nodeCA) > nodepki.MaxPEMBytes || hash(pins.nodeCA) != pins.nodeCAHash ||
		time.Now().Before(registration.RollbackIntent) || !time.Now().Before(pins.expires) {
		return ErrRecoveryRequired
	}
	defer runtime.KeepAlive(original)
	root, err := lockedUpgradeDataStamp(data)
	if err != nil {
		return ErrRecoveryRequired
	}
	valid := func(raw []byte, want int64) bool {
		sequence, cert, expires, ok := nodeclient.ReviewUpgradeIdentity(raw, pins.nodeCA, pins.node, pins.serverURL, pins.serverCAHash)
		return ok && sequence == want && cert == pins.certificate && expires.Equal(pins.expires)
	}
	first, err := openUpgradeAgentRecord(data, upgradeIdentityName)
	if err != nil {
		return ErrRecoveryRequired
	}
	defer first.close()
	clean := func(m *upgradeReportMarker) bool {
		return cleanUpgradeStart(m.state) && upgradeAgentRecordAbsent(m.state, upgradeReportMarkerName)
	}
	if !clean(first) || first.stateStamp.Dev != original.stateStamp.Dev || first.stateStamp.Ino != original.stateStamp.Ino ||
		!valid(original.raw, registration.Sequence-1) {
		return ErrRecoveryRequired
	}
	// The agent fsyncs a new identity and renames it over the original
	// before posting. The old descriptor must now refer to an unlinked file.
	var old unix.Stat_t
	if unix.Fstat(int(original.file.Fd()), &old) != nil || uint64(old.Dev) != original.fileStamp.Dev || old.Ino != original.fileStamp.Ino {
		return ErrRecoveryRequired
	}
	if posted {
		if old.Nlink != 0 || !valid(first.raw, registration.Sequence) {
			return ErrRecoveryRequired
		}
	} else if first.stateStamp != original.stateStamp || first.fileStamp != original.fileStamp || !bytes.Equal(first.raw, original.raw) {
		return ErrRecoveryRequired
	}
	last, err := openUpgradeAgentRecord(data, upgradeIdentityName)
	if err != nil {
		return ErrRecoveryRequired
	}
	defer last.close()
	parent, mount, ok := upgradeAgentLockParent(original.state)
	current, liveMount, intact := upgradeAgentLockParent(last.state)
	end, err := lockedUpgradeDataStamp(data)
	if err != nil || root != end || !ok || !intact || parent != current || mount != liveMount ||
		current != last.stateStamp || first.stateStamp != last.stateStamp || first.fileStamp != last.fileStamp ||
		!bytes.Equal(first.raw, last.raw) || !clean(last) || !time.Now().Before(pins.expires) || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	return nil
}
