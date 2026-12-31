package serviceinstall

import (
	"context"
	"encoding/json"
	"os"
	"reflect"

	"github.com/shapehost/shapebox/internal/upgradegrant"
	"golang.org/x/sys/unix"
)

// Never enter from restart. The caller holds DATA and excludes other
// service operations from the verified helper through controlled startup.
// Even a failed creation can leave reopening evidence. Never retry here.
func recordUpgradeReopen(ctx context.Context, s *terminalStage, authenticated *upgradeJournalSnapshot, proof upgradeHistoricalProof, plan upgradeJournalPlan, check func(context.Context) error, syncFile func(*os.File) error, lock *upgradeAgentLock) (*upgradeJournalSnapshot, *upgradeReportMarker, error) {
	return appendStoppedJournal(ctx, s, authenticated, proof, plan, 9, false, check, syncFile, lock)
}

// Each step from intent through reopening appends exclusively
// to the same authenticated attempt. Only reopening may publish a marker.
func advanceStoppedJournal(ctx context.Context, s *terminalStage, authenticated *upgradeJournalSnapshot, proof upgradeHistoricalProof, plan upgradeJournalPlan, next int, check func(context.Context) error, syncFile func(*os.File) error) (*upgradeJournalSnapshot, *upgradeReportMarker, error) {
	return appendStoppedJournal(ctx, s, authenticated, proof, plan, next, false, check, syncFile, nil)
}

// Check the authenticated forward prefix before entering recovery and again
// at the journal append. A candidate may have run after the swapped record,
// even without a durable helper_started record. An eligible prefix alone
// never establishes ownership or authorizes a stop or file replacement.
func activeRollbackPredecessor(proof upgradeHistoricalProof, count int) string {
	prev := upgradeRollbackPredecessor(count)
	if prev == "" || proof.Compat == nil {
		return ""
	}
	disposition, err := rollbackDisposition(proof, count)
	if err != nil || disposition != upgradeInspectBackups {
		return ""
	}
	return prev
}

// The active caller must establish rollback safety under the original
// locks. Recording intent alone never authorizes recovery or a restart.
func recordRollbackIntent(ctx context.Context, s *terminalStage, authenticated *upgradeJournalSnapshot, proof upgradeHistoricalProof, plan upgradeJournalPlan, check func(context.Context) error, syncFile func(*os.File) error) (*upgradeJournalSnapshot, error) {
	if authenticated == nil || len(authenticated.attempts) == 0 {
		return nil, ErrRecoveryRequired
	}
	last := authenticated.attempts[len(authenticated.attempts)-1]
	count := len(authenticated.records[last]) - 1 // exclude plan.json
	updated, _, err := appendStoppedJournal(ctx, s, authenticated, proof, plan, count, true, check, syncFile, nil)
	return updated, err
}

func appendStoppedJournal(ctx context.Context, s *terminalStage, authenticated *upgradeJournalSnapshot, proof upgradeHistoricalProof, plan upgradeJournalPlan, next int, rollback bool, check func(context.Context) error, syncFile func(*os.File) error, lock *upgradeAgentLock) (*upgradeJournalSnapshot, *upgradeReportMarker, error) {
	if check == nil {
		return nil, nil, ErrRecoveryRequired
	}
	return appendCheckedJournal(ctx, s, authenticated, proof, plan, next, rollback, func(step context.Context, _ *upgradeJournalSnapshot) error { return check(step) }, syncFile, lock)
}

// Pass the writer's expected snapshot on both sides of the durable append.
// A callback must never promote an independent rescan to trusted history.
func appendCheckedJournal(ctx context.Context, s *terminalStage, authenticated *upgradeJournalSnapshot, proof upgradeHistoricalProof, plan upgradeJournalPlan, next int, rollback bool, check func(context.Context, *upgradeJournalSnapshot) error, syncFile func(*os.File) error, lock *upgradeAgentLock) (*upgradeJournalSnapshot, *upgradeReportMarker, error) {
	if (next < 0 || next > 9) || upgradeReviewExpired(ctx) || check == nil || syncFile == nil || !s.intact() {
		return nil, nil, ErrRecoveryRequired
	}
	name, raw, err := nextStartRecord(s.data, authenticated, proof, plan, next)
	if err != nil {
		return nil, nil, ErrRecoveryRequired
	}
	var intent upgradeJournalStage
	if !canonicalUpgradeRecord(string(raw), &intent) {
		return nil, nil, ErrRecoveryRequired
	}
	if rollback {
		// Reuse the exact binding and link from the authenticated forward
		// prefix. Only the stage changes at the rollback branch.
		prev := activeRollbackPredecessor(proof, next)
		if prev == "" ||
			intent.PreviousSHA256 != hash([]byte(authenticated.records[name][prev+".json"])) {
			return nil, nil, ErrRecoveryRequired
		}
		intent.Stage = "rollback_intent"
		raw, err = json.Marshal(intent)
		if err != nil {
			return nil, nil, ErrRecoveryRequired
		}
	}
	expected, err := scanUpgradeRecords(s.data)
	if err != nil || !reflect.DeepEqual(expected, authenticated) || !roomForStart(expected.remaining, raw, intent, next) {
		return nil, nil, ErrRecoveryRequired
	}
	var pending *pendingPublication
	if !rollback && next == 9 {
		pending = &pendingPublication{upgradegrant.Pending{Authorization: intent.Binding.AuthorizationSHA256, Plan: intent.Binding.PlanSHA256}, lock}
	}
	return appendClosedRecord(ctx, s, expected, name, intent.Stage+".json", raw, next <= 1, pending, func(step context.Context) error { return check(step, expected) }, syncFile)
}

// The writer supplies a private copy of the exact journal it just
// authenticated. Only admission_reopen_intent can publish a marker.
func appendClosedRecord(ctx context.Context, s *terminalStage, expected *upgradeJournalSnapshot, name, file string, raw []byte, liveAgent bool, pending *pendingPublication, check func(context.Context) error, syncFile func(*os.File) error) (*upgradeJournalSnapshot, *upgradeReportMarker, error) {
	if (pending != nil) != (file == "admission_reopen_intent.json") || len(raw) == 0 || len(raw) > 16<<10 || int64(len(raw)) > expected.remaining {
		return nil, nil, ErrRecoveryRequired
	}
	pins := upgradeJournalSnapshot{stamps: make(map[string]upgradeJournalStamp)}
	parent, err := pins.open(s.data, "service-upgrade", true)
	if err != nil {
		return nil, nil, ErrRecoveryRequired
	}
	defer parent.Close()
	dir, err := pins.open(parent, name, true)
	if err != nil {
		return nil, nil, ErrRecoveryRequired
	}
	defer dir.Close()
	for path, stamp := range pins.stamps {
		if expected.stamps[path] != stamp {
			return nil, nil, ErrRecoveryRequired
		}
	}
	state, err := pins.open(s.data, "service-agent", true)
	if err != nil {
		return nil, nil, ErrRecoveryRequired
	}
	defer state.Close()
	original := pins.stamps[state.Name()]
	var held *os.File
	checked := func(step context.Context) error {
		if upgradeReviewExpired(step) || (pending != nil && !pending.lock.matches(state)) || check(step) != nil {
			return ErrRecoveryRequired
		}
		current, err := scanUpgradeRecords(s.data)
		if err != nil || !reflect.DeepEqual(expected, current) {
			return ErrRecoveryRequired
		}
		fresh, err := pins.open(s.data, "service-agent", true)
		if err != nil {
			return ErrRecoveryRequired
		}
		defer fresh.Close()
		stamp := pins.stamps[fresh.Name()]
		if stamp.Dev != original.Dev || stamp.Ino != original.Ino || !cleanUpgradeStart(state) {
			return ErrRecoveryRequired
		}
		for _, f := range []*os.File{parent, dir, held} {
			var st unix.Stat_t
			if f != nil && (unix.Fstat(int(f.Fd()), &st) != nil || interruptedStamp(st) != expected.stamps[f.Name()]) {
				return ErrRecoveryRequired
			}
		}
		if upgradeReviewExpired(step) {
			return ErrRecoveryRequired
		}
		return nil
	}
	absent := func() bool {
		// Intent and staging run with a live agent. A heartbeat may replace
		// identity.json while checked still pins the directory and
		// excludes revocation and startup acknowledgements.
		return checked(ctx) == nil && (liveAgent || pins.stamps[state.Name()] == original) && s.intact() && upgradeAgentRecordAbsent(state, upgradeReportMarkerName)
	}
	if !absent() {
		return nil, nil, ErrRecoveryRequired
	}
	defer func() {
		if held != nil {
			held.Close()
		}
	}()
	if appendStartFile(dir, expected, name, file, raw, &held, syncFile) != nil || !absent() {
		return nil, nil, ErrRecoveryRequired
	}
	if pending == nil {
		err = held.Close()
		held = nil
		if err != nil || upgradeReviewExpired(ctx) {
			return nil, nil, ErrRecoveryRequired
		}
		return expected, nil, nil
	}
	marker, err := s.publishPending(ctx, *pending, checked, syncFile)
	if err != nil {
		return nil, nil, ErrRecoveryRequired
	}
	err = held.Close()
	held = nil
	if err != nil {
		marker.close()
		return nil, nil, ErrRecoveryRequired
	}
	return expected, marker, nil
}

func roomForStart(remaining int64, raw []byte, intent upgradeJournalStage, next int) bool {
	// Reserve every remaining stage and the largest eligible receipt before
	// making the first irreversible change.
	need := int64(len(raw) + 16<<10)
	if intent.Stage == "rollback_intent" {
		// Only the terminal receipt can follow a successful rollback.
		return remaining >= need
	}
	prev := hash(raw)
	for _, stage := range upgradegrant.CompletedStages()[next+1:] {
		b, err := json.Marshal(upgradeJournalStage{stage, intent.Binding, prev})
		if err != nil {
			return false
		}
		need += int64(len(b))
		prev = hash(b)
	}
	return remaining >= need
}
