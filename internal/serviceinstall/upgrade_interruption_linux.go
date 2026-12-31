package serviceinstall

import (
	"context"
	"encoding/json"
	"os"
	"reflect"
	"time"

	"golang.org/x/sys/unix"
)

type interruptedJournal struct {
	*upgradeJournalSnapshot
	pending string
}

func scanInterruptedJournal(data *os.File) (*interruptedJournal, error) {
	s, err := scanUpgradeRecords(data)
	if err != nil || len(s.attempts) == 0 {
		return nil, ErrRecoveryRequired
	}
	state, err := s.open(data, "service-agent", true)
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	defer state.Close()
	if !upgradeAgentRecordAbsent(state, nodeHealthAckName+".tmp") {
		return nil, ErrRecoveryRequired
	}
	var st unix.Stat_t
	err = unix.Fstatat(int(state.Fd()), upgradeReportMarkerName, &st, unix.AT_SYMLINK_NOFOLLOW)
	if err == unix.ENOENT {
		if !upgradeAgentRecordAbsent(state, nodeHealthAckName) {
			return nil, ErrRecoveryRequired
		}
		return &interruptedJournal{s, ""}, nil
	}
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	m, err := openUpgradeReportMarker(data)
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	defer m.close()
	if m.stateStamp != s.stamps[state.Name()] || m.fileStamp.Ino != st.Ino || m.fileStamp.Dev != uint64(st.Dev) ||
		m.fileStamp.Changed != st.Ctim || m.fileStamp.Size > s.remaining {
		return nil, ErrRecoveryRequired
	}
	s.stamps[m.file.Name()] = m.fileStamp
	return &interruptedJournal{s, string(m.raw)}, nil
}

// The caller protects DATA and retains the exclusive installer lock across
// this diagnostic. The independently supplied proof describes intent time.
// Reuse both witnesses to check issuance and the preceding settled history,
// never to offer this already consumed grant for another attempt.
func (w upgradeIssuerWitness) reviewInterruptedLocked(ctx context.Context, data *os.File, s upgradeCurrentSource, prior upgradeIssuerHead, rows []string, reviewed, historical string) (upgradeDisposition, error) {
	result, _, err := w.reviewInterruption(ctx, data, s, prior, rows, reviewed, historical, nil, nil, false)
	return result, err
}

// The observer must independently pin and protect the file inventory for
// the whole review. It receives no paths or metadata from the journal.
type observeUpgradeForms func(context.Context) (backups, live map[string]upgradeBackupFile, err error)

// The caller pins and protects /opt throughout. Review both executables
// and the replaceable files against the same interrupted plan and lock.
// Never return a partial comparison after an observation or recheck error.
func (w upgradeIssuerWitness) reviewBackupFormsLocked(ctx context.Context, data, opt *os.File, s upgradeCurrentSource, prior upgradeIssuerHead, rows []string, reviewed, historical string, observe observeUpgradeForms) (map[string]bool, error) {
	if observe == nil {
		return nil, ErrRecoveryRequired
	}
	_, forms, err := w.reviewInterruption(ctx, data, s, prior, rows, reviewed, historical, observe, &interruptedReleases{opt: opt}, false)
	return forms, err
}

// Keep rollback diagnostics separate from ordinary interrupted upgrades.
// The observer must distinguish a complete backup inventory from a partial read.
func (w upgradeIssuerWitness) reviewRollbackFormsLocked(ctx context.Context, data, opt *os.File, s upgradeCurrentSource, prior upgradeIssuerHead, rows []string, reviewed, historical string, observe observeUpgradeForms) (map[string]bool, error) {
	if observe == nil {
		return nil, ErrRecoveryRequired
	}
	_, forms, err := w.reviewInterruption(ctx, data, s, prior, rows, reviewed, historical, observe, &interruptedReleases{opt: opt}, true)
	return forms, err
}

func (w upgradeIssuerWitness) reviewInterruption(ctx context.Context, data *os.File, s upgradeCurrentSource, prior upgradeIssuerHead, rows []string, reviewed, historical string, observe observeUpgradeForms, releases *interruptedReleases, rollingBack bool) (upgradeDisposition, map[string]bool, error) {
	refuse := func() (upgradeDisposition, map[string]bool, error) {
		return upgradeRetainUnknown, nil, ErrRecoveryRequired
	}
	if data == nil || upgradeReviewExpired(ctx) || len(historical) > 128<<10 {
		return refuse()
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var proof upgradeHistoricalProof
	if decode([]byte(historical), &proof) != nil || proof.Host.DataDir != data.Name() {
		return refuse()
	}
	canonical, err := json.Marshal(proof)
	if err != nil || string(canonical) != historical {
		return refuse()
	}
	root, err := lockedUpgradeDataStamp(data)
	if err != nil || root.Dev != proof.Host.DataDevice || root.Ino != proof.Host.DataInode {
		return refuse()
	}
	before, err := scanInterruptedJournal(data)
	if err != nil || upgradeReviewExpired(ctx) {
		return refuse()
	}
	last := len(before.attempts) - 1
	dir := before.attempts[last]
	records := before.records[dir]
	tail := upgradeInterruptedTail{NodeID: s.NodeID, Reviewed: reviewed, Directory: dir, Proof: proof, Records: records,
		Exhaustive: true, Reopen: upgradeMarkerAbsent, Pending: upgradeMarkerAbsent}
	if _, ok := records["admission_reopen_intent.json"]; ok {
		tail.Reopen = upgradeMarkerPresent
	}
	if before.pending != "" {
		var plan upgradeJournalPlan
		r, err := parseUpgradeReport([]byte(before.pending))
		if err != nil || !canonicalUpgradeRecord(records["plan.json"], &plan) ||
			r != (upgradeReport{Authorization: plan.Binding.AuthorizationSHA256, Plan: reviewed}) {
			return refuse()
		}
		tail.Pending = upgradeMarkerPresent
	}
	// Sample identities before the witness calls. Hash executable bytes only
	// after authenticating the interrupted plan and historical installation.
	var retained *retainedReceiptReview
	if releases != nil && releases.retained != nil {
		retained = releases.retained
		if rollingBack || observe != nil || releases.stopped != nil || releases.confirmRollback != nil {
			return refuse()
		}
		if retained.capture(ctx, tail) != nil || retained.confirmUnverified != nil &&
			(retained.rollback != nil || releases.confirmIntent != nil || retained.receipt.Outcome != "node_unverified") {
			return refuse()
		}
	}
	var initial interruptedReleaseStamps
	if releases != nil {
		initial, err = releases.scan(ctx, tail, false)
		if err != nil {
			return refuse()
		}
	}
	var result upgradeDisposition
	var settled upgradeReplayHistory
	scan := func(snapshot upgradeSnapshot, verify verifyUpgradeRecords) (upgradeConsumption, error) {
		h, err := before.settledPrefix(snapshot, proof.HeadReceiptSHA256, verify)
		if err != nil {
			return nil, ErrRecoveryRequired
		}
		if retained != nil {
			result, err = retained.classify(h, tail, s.Initial, before)
		} else if rollingBack {
			if observe == nil || checkUpgradeRollbackIntent(h, tail) != nil {
				return nil, ErrRecoveryRequired
			}
			result = upgradeInspectBackups
		} else {
			result, err = classifyUpgradeInterruption(h, tail)
		}
		if err != nil {
			return nil, ErrRecoveryRequired
		}
		settled = h
		return consumedUpgradeAuthorizations(h, snapshot.HeadSHA256)
	}
	pins, head, err := w.verifyIntentHistory(ctx, s, scan, prior, rows, records["plan.json"], reviewed, proof)
	if err != nil || result == upgradeRetainUnknown {
		return refuse()
	}
	if observe != nil && (result != upgradeInspectBackups || releases == nil || !initial.targetPresent) {
		return refuse()
	}
	if releases != nil {
		if stamp, err := lockedUpgradeDataStamp(data); err != nil || stamp != root {
			return refuse()
		}
		verified, err := releases.scan(ctx, tail, true)
		if err != nil || verified != initial {
			return refuse()
		}
	}
	if retained != nil && (!initial.targetPresent || retained.compare(ctx, tail, s.Initial, initial.target[1]) != nil) {
		return refuse()
	}
	if releases != nil && releases.stopped != nil {
		// Only the two authenticated prefixes with a stopped node and a
		// running helper are eligible. A nearby stage is ambiguous.
		_, closed := records["admission_closed.json"]
		_, started := records["helper_started.json"]
		admission := result == upgradeInspectAdmission && closed && len(records) == 4
		restart := result == upgradeInspectBackups && started && len(records) == 9
		// Even after the target starts, the prior agent must still be the
		// original file observed at intent, including its inode and ctime.
		if rollingBack || observe != nil || !initial.targetPresent || (!admission && !restart) ||
			releases.intentAgent != initial.installed[1] {
			return refuse()
		}
		// Both witness reads and the release hashes can take time. Do not
		// probe a process for an already displaced journal.
		current, err := scanInterruptedJournal(data)
		if err != nil || !reflect.DeepEqual(before, current) {
			return refuse()
		}
		if stamp, err := lockedUpgradeDataStamp(data); err != nil || stamp != root || upgradeReviewExpired(ctx) {
			return refuse()
		}
		if releases.stopped(ctx, settled, tail) != nil || upgradeReviewExpired(ctx) {
			return refuse()
		}
		if stamp, err := lockedUpgradeDataStamp(data); err != nil || stamp != root {
			return refuse()
		}
	}
	var forms map[string]bool
	if observe != nil {
		if upgradeReviewExpired(ctx) {
			return refuse()
		}
		// Recheck the lock after hashing both agents and before sampling.
		if stamp, err := lockedUpgradeDataStamp(data); err != nil || stamp != root {
			return refuse()
		}
		backups, live, err := observe(ctx)
		if err != nil || upgradeReviewExpired(ctx) {
			return refuse()
		}
		if stamp, err := lockedUpgradeDataStamp(data); err != nil || stamp != root {
			return refuse()
		}
		inspect := inspectUpgradeBackupForms
		if rollingBack {
			inspect = inspectUpgradeRollbackForms
		}
		forms, err = inspect(settled, tail, s.Initial, backups, live)
		if err != nil {
			return refuse()
		}
	}
	// The last service observation can itself block. Bracket it with
	// release, journal and DATA checks under the same review deadline.
	unchanged := func() bool {
		if releases != nil {
			if final, err := releases.scan(ctx, tail, false); err != nil || final != initial {
				return false
			}
		}
		if retained != nil {
			if _, _, err := retained.files.confirm(ctx, retained.forms); err != nil {
				return false
			}
		}
		after, err := scanInterruptedJournal(data)
		final, statErr := lockedUpgradeDataStamp(data)
		return err == nil && statErr == nil && root == final && reflect.DeepEqual(before, after) && !upgradeReviewExpired(ctx)
	}
	if !unchanged() {
		return refuse()
	}
	if retained != nil && retained.confirmUnverified != nil {
		if result != upgradeRetainReopened || retained.confirmUnverified(ctx) != nil || !unchanged() {
			return refuse()
		}
	}
	if retained != nil && retained.rollback != nil {
		if retained.rollback.confirm(ctx, data, s, pins, head, historical, before, tail, initial.installed[1], unchanged) != nil || !unchanged() {
			return refuse()
		}
	}
	if releases != nil && releases.confirmIntent != nil {
		if rollingBack || observe != nil || retained != nil || releases.stopped != nil || releases.confirmRollback != nil ||
			releases.confirmIntent(ctx) != nil || !unchanged() {
			return refuse()
		}
	}
	if releases != nil && releases.confirmRollback != nil {
		if !rollingBack || observe == nil || releases.confirmRollback(ctx) != nil || !unchanged() {
			return refuse()
		}
	}
	if releases != nil {
		releases.present = initial.targetPresent
	}
	return result, forms, nil
}

// Authenticate every settled attempt before interpreting the last directory.
func (before *interruptedJournal) settledPrefix(snapshot upgradeSnapshot, head string, verify verifyUpgradeRecords) (upgradeReplayHistory, error) {
	last := len(before.attempts) - 1
	if last < 0 || hash([]byte(before.install["intent.json"])) != snapshot.InstallIntentSHA256 ||
		hash([]byte(before.install["complete.json"])) != snapshot.InstallReceiptSHA256 || head != snapshot.HeadSHA256 {
		return upgradeReplayHistory{}, ErrRecoveryRequired
	}
	return before.settledHistory(snapshot.InstallReceiptSHA256, before.attempts[:last], verify)
}
