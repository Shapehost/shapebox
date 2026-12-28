package serviceinstall

import (
	"context"
	"os"
	"reflect"
	"runtime"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
	"golang.org/x/sys/unix"
)

// The installation pins and historical evidence are supplied independently
// of the marker. Reuse the same signed plan and chain checks as replay.
func (j *upgradeJournalSnapshot) matchesTerminal(pins upgradeJournalPins, inv upgradeInventory, t upgradegrant.Terminal) bool {
	if len(j.attempts) == 0 || pins.HeadSHA256 != t.Receipt ||
		hash([]byte(j.install["intent.json"])) != pins.InstallIntentSHA256 ||
		hash([]byte(j.install["complete.json"])) != pins.InstallReceiptSHA256 {
		return false
	}
	history, err := j.settledHistory(pins.InstallReceiptSHA256, j.attempts, inv.verifyRecords)
	if err != nil {
		return false
	}
	if _, err := consumedUpgradeAuthorizations(history, pins.HeadSHA256); err != nil {
		return false
	}
	last := history.Attempts[len(history.Attempts)-1]
	return last.Completion != nil && last.Outcome == t.Outcome && last.Intent.AuthorizationSHA256 == t.Authorization && last.Intent.PlanSHA256 == t.Plan
}

// The installer must keep exclusive ownership of DATA and protected staging.
// confirm must obtain an authenticated committed result for this installation,
// never an inventory echo. No transport is selected by this private operation.
func retireUpgradeTerminal(ctx context.Context, s *terminalStage, pins upgradeJournalPins, inv upgradeInventory, expected upgradegrant.Terminal, confirm func(context.Context) (upgradegrant.SettlementAck, error), syncFile func(*os.File) error) error {
	if upgradeReviewExpired(ctx) || confirm == nil || syncFile == nil || !expected.Valid() || !s.intact() {
		return ErrRecoveryRequired
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	defer runtime.KeepAlive(s)
	m, err := openUpgradeReportMarker(s.data)
	if err != nil {
		return ErrRecoveryRequired
	}
	defer m.close()
	report, ok := upgradegrant.ParseTerminal(m.raw)
	if !ok || report != expected {
		return ErrRecoveryRequired
	}
	before, err := scanUpgradeRecords(s.data)
	if err != nil || !before.matchesTerminal(pins, inv, expected) {
		return ErrRecoveryRequired
	}
	stable := func(staged ...string) bool {
		if upgradeReviewExpired(ctx) {
			return false
		}
		now, err := scanUpgradeRecords(s.data)
		if err != nil || !reflect.DeepEqual(now, before) || !s.intact(staged...) {
			return false
		}
		// Heartbeats may update other entries in the agent directory.
		pins := upgradeJournalSnapshot{stamps: make(map[string]upgradeJournalStamp)}
		state, err := pins.open(s.data, "service-agent", true)
		if err != nil {
			return false
		}
		defer state.Close()
		stamp := pins.stamps[state.Name()]
		return stamp.Dev == m.stateStamp.Dev && stamp.Ino == m.stateStamp.Ino && cleanUpgradeStart(state) && !upgradeReviewExpired(ctx)
	}
	original := func() bool {
		var st unix.Stat_t
		return stable() && terminalFileMatches(m.state, upgradeReportMarkerName, m.file, m.raw) &&
			unix.Fstat(int(m.file.Fd()), &st) == nil && interruptedStamp(st) == m.fileStamp && !upgradeReviewExpired(ctx)
	}
	if !original() {
		return ErrRecoveryRequired
	}
	ack, err := confirm(ctx)
	if err != nil || !ack.Matches(inv.NodeID, expected) || !original() {
		return ErrRecoveryRequired
	}

	// Move first, then identify the displaced object by its still-open file.
	// Never unlink by name in a directory writable by the agent.
	from, to := int(m.state.Fd()), int(s.dir.Fd())
	if unix.Renameat2(from, upgradeReportMarkerName, to, "marker", unix.RENAME_NOREPLACE) != nil {
		return ErrRecoveryRequired
	}
	displaced := func() bool {
		return stable("marker") && upgradeAgentRecordAbsent(m.state, upgradeReportMarkerName) && terminalFileMatches(s.dir, "marker", m.file, m.raw) && !upgradeReviewExpired(ctx)
	}
	if !displaced() || syncFile(m.state) != nil || syncFile(s.dir) != nil || !displaced() {
		return ErrRecoveryRequired
	}
	if unix.Unlinkat(to, "marker", 0) != nil || syncFile(s.dir) != nil || !stable() || !upgradeAgentRecordAbsent(m.state, upgradeReportMarkerName) {
		return ErrRecoveryRequired
	}
	return nil
}
