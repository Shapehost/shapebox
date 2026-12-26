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

// Keep compact verification separate. Full rollback evidence is meaningful
// only inside the signed snapshot replay with independent release pins.
func (j *upgradeJournalSnapshot) terminalConsumption(pins upgradeJournalPins, verify verifyUpgradeRecords, t upgradegrant.Terminal) (upgradeConsumption, error) {
	if len(j.attempts) == 0 || pins.HeadSHA256 != t.Receipt ||
		hash([]byte(j.install["intent.json"])) != pins.InstallIntentSHA256 ||
		hash([]byte(j.install["complete.json"])) != pins.InstallReceiptSHA256 {
		return nil, ErrRecoveryRequired
	}
	history, err := j.settledHistory(pins.InstallReceiptSHA256, j.attempts, verify)
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	last := history.Attempts[len(history.Attempts)-1]
	if last.Completion == nil || last.Outcome != t.Outcome || last.Intent.AuthorizationSHA256 != t.Authorization || last.Intent.PlanSHA256 != t.Plan {
		return nil, ErrRecoveryRequired
	}
	return consumedUpgradeAuthorizations(history, pins.HeadSHA256)
}

type signedTerminalHistory struct {
	source upgradeCurrentSource
	latest string
	reply  upgradeCurrentReply
}

// The custodian supplies an immutable archive entry and independently
// retained current digest. Neither the report nor the local journal can
// choose the head. A live challenge response is not an archive entry.
func (h signedTerminalHistory) verify(ctx context.Context, s *terminalStage, j *upgradeJournalSnapshot, t upgradegrant.Terminal) error {
	source := h.source
	if !source.boundedPins() || len(source.Initial.Plan) > maxJSON || source.firstReportSHA256 != "" ||
		h.reply.Signature != nil || !h.reply.bounded() || !validHash(h.latest) || h.reply.digest() != h.latest {
		return ErrRecoveryRequired
	}
	plan, err := ParsePlan([]byte(source.Initial.Plan))
	if err != nil || plan.Snapshot.DataDir != s.data.Name() || plan.Snapshot.DataDevice != s.root.Dev || plan.Snapshot.DataInode != s.root.Ino {
		return ErrRecoveryRequired
	}
	_, err = source.verifySnapshotHistory(ctx, h.reply, func(snapshot upgradeSnapshot, verify verifyUpgradeRecords) (upgradeConsumption, error) {
		pins := upgradeJournalPins{snapshot.InstallIntentSHA256, snapshot.InstallReceiptSHA256, snapshot.HeadSHA256}
		return j.terminalConsumption(pins, verify, t)
	})
	return err
}

// The installer must keep exclusive ownership of DATA and protected staging.
// confirm must obtain an authenticated committed result for this installation,
// never an inventory echo. No transport is selected by this private operation.
func retireUpgradeTerminal(ctx context.Context, s *terminalStage, pins upgradeJournalPins, inv upgradeInventory, expected upgradegrant.Terminal, confirm func(context.Context) (upgradegrant.SettlementAck, error), syncFile func(*os.File) error) error {
	return retireTerminalLocked(ctx, s, pins, inv, nil, expected, confirm, syncFile)
}

func retireSignedUpgradeTerminal(ctx context.Context, s *terminalStage, source upgradeCurrentSource, latest string, reply upgradeCurrentReply, expected upgradegrant.Terminal, confirm func(context.Context) (upgradegrant.SettlementAck, error), syncFile func(*os.File) error) error {
	history := signedTerminalHistory{source, latest, reply}
	return retireTerminalLocked(ctx, s, upgradeJournalPins{}, upgradeInventory{NodeID: source.NodeID}, &history, expected, confirm, syncFile)
}

func retireTerminalLocked(ctx context.Context, s *terminalStage, pins upgradeJournalPins, inv upgradeInventory, signed *signedTerminalHistory, expected upgradegrant.Terminal, confirm func(context.Context) (upgradegrant.SettlementAck, error), syncFile func(*os.File) error) error {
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
	if err != nil {
		return ErrRecoveryRequired
	}
	if signed != nil {
		if inv.NodeID != signed.source.NodeID || signed.verify(ctx, s, before, expected) != nil {
			return ErrRecoveryRequired
		}
	} else if _, err := before.terminalConsumption(pins, inv.verifyRecords, expected); err != nil {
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
	// Confirmation can outlast the archive or change caller-owned proof
	// and key slices. Replay against the same external digest before moving.
	if err != nil || !ack.Matches(inv.NodeID, expected) || upgradeReviewExpired(ctx) ||
		(signed != nil && signed.verify(ctx, s, before, expected) != nil) || !original() {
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
