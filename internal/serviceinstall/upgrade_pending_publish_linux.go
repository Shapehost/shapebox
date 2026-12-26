package serviceinstall

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"runtime"

	"github.com/shapehost/shapebox/internal/upgradegrant"
	"golang.org/x/sys/unix"
)

type pendingPublication struct {
	pair upgradegrant.Pending
	lock *upgradeAgentLock
}

// Only the writer of the durable admission_reopen_intent can publish.
// It retains DATA, service exclusion and the journal pins through check.
// Any uncertainty leaves the created names for recovery. On success the
// caller owns the returned marker and must retain it through handoff.
func (s *terminalStage) publishPending(ctx context.Context, pending pendingPublication, check func(context.Context) error, syncFile func(*os.File) error) (result *upgradeReportMarker, err error) {
	if upgradeReviewExpired(ctx) || pending.lock == nil || !pending.pair.Valid() || check == nil || syncFile == nil || !s.intact() {
		return nil, ErrRecoveryRequired
	}
	defer runtime.KeepAlive(s)
	pins := upgradeJournalSnapshot{stamps: make(map[string]upgradeJournalStamp)}
	state, err := pins.open(s.data, "service-agent", true)
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	defer state.Close()
	original := pins.stamps[state.Name()]
	valid := func(want upgradeJournalStamp, staged ...string) bool {
		if upgradeReviewExpired(ctx) || check(ctx) != nil || !s.intact(staged...) || !cleanUpgradeStart(state) {
			return false
		}
		current, err := pins.open(s.data, "service-agent", true)
		if err != nil {
			return false
		}
		defer current.Close()
		return want.Dev == original.Dev && want.Ino == original.Ino &&
			pins.stamps[current.Name()] == want && !upgradeReviewExpired(ctx)
	}
	raw, err := json.Marshal(pending.pair)
	if err != nil || !valid(original) || !upgradeAgentRecordAbsent(state, upgradeReportMarkerName) {
		return nil, ErrRecoveryRequired
	}
	file, err := s.stageMarker(raw, syncFile)
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	defer func() {
		if file.Close() != nil {
			if result != nil {
				result.close()
			}
			result, err = nil, ErrRecoveryRequired
		}
	}()
	if !valid(original, "marker") || !upgradeAgentRecordAbsent(state, upgradeReportMarkerName) ||
		!terminalFileMatches(s.dir, "marker", file, raw) || upgradeReviewExpired(ctx) ||
		unix.Renameat2(int(s.dir.Fd()), "marker", int(state.Fd()), upgradeReportMarkerName, unix.RENAME_NOREPLACE) != nil {
		return nil, ErrRecoveryRequired
	}

	// The rename advances both directory and file ctime. Keep the original
	// descriptors and compare against the new stamps across both syncs.
	m, err := openUpgradeReportMarker(s.data)
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	// Only this successful no-replace rename may advance the directory
	// stamp. Keep the same mount, inode, lock file and open description.
	lock := pending.lock
	if lock.parent != original || original.Dev != m.stateStamp.Dev || original.Ino != m.stateStamp.Ino ||
		!bytes.Equal(m.raw, raw) || !terminalFileMatches(state, upgradeReportMarkerName, file, raw) {
		m.close()
		return nil, ErrRecoveryRequired
	}
	lock.parent = m.stateStamp
	published := func() bool {
		var st unix.Stat_t
		return valid(m.stateStamp) && bytes.Equal(m.raw, raw) &&
			terminalFileMatches(state, upgradeReportMarkerName, file, raw) &&
			unix.Fstat(int(file.Fd()), &st) == nil && interruptedStamp(st) == m.fileStamp && !upgradeReviewExpired(ctx)
	}
	if !published() || syncFile(state) != nil || !lock.matches(state) || syncFile(s.dir) != nil || !published() {
		m.close()
		return nil, ErrRecoveryRequired
	}
	return m, nil
}
