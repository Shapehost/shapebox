package serviceinstall

import (
	"context"
	"os"
	"reflect"
	"time"
)

// compareFirstReportFilesLocked is an offline comparison against independently
// pinned roots. The caller retains the DATA lock and excludes namespace and
// service changes. These observations cannot establish file identities at
// receipt creation, running process health, or permission to acknowledge.
func (w upgradeIssuerWitness) compareFirstReportFilesLocked(ctx context.Context, data, opt *os.File, s upgradeCurrentSource, prior upgradeIssuerHead, rows []string, reporter string, capability []byte, responder upgradeCurrentResponder, files upgradeFormFiles, historical string) error {
	return w.reviewFirstReportLocked(ctx, data, opt, s, prior, rows, reporter, capability, responder, files, historical, nil)
}

// The caller must additionally exclude service and namespace changes on
// the installed host. A successful comparison still leaves delivery pending.
func (w upgradeIssuerWitness) compareRunningFirstReportLocked(ctx context.Context, data, opt *os.File, s upgradeCurrentSource, prior upgradeIssuerHead, rows []string, reporter string, capability []byte, responder upgradeCurrentResponder, files upgradeFormFiles, historical string) error {
	if opt == nil || opt.Name() != "/opt" || files.units == nil || files.units.Name() != TeardownUnitDir ||
		files.config == nil || files.config.Name() != configRoot {
		return ErrRecoveryRequired
	}
	live := runningReportReview{observeRunningUpgrade, runningHelperGeneration}
	return w.reviewFirstReportLocked(ctx, data, opt, s, prior, rows, reporter, capability, responder, files, historical, &live)
}

func (w upgradeIssuerWitness) reviewFirstReportLocked(ctx context.Context, data, opt *os.File, s upgradeCurrentSource, prior upgradeIssuerHead, rows []string, reporter string, capability []byte, responder upgradeCurrentResponder, files upgradeFormFiles, historical string, liveReview *runningReportReview) error {
	var proof upgradeHistoricalProof
	if upgradeReviewExpired(ctx) || reporter != s.NodeID || responder.observe == nil || opt == nil ||
		files.units == nil || files.config == nil || files.backups == nil || len(historical) > 128<<10 ||
		decode([]byte(historical), &proof) != nil || proof.NodeID != reporter ||
		files.forwarding != (proof.Installed.Forwarding != nil) {
		return ErrRecoveryRequired
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	roots, err := lockUpgradeServiceRoots(data, files.units, files.config, files.units.Name(), files.config.Name())
	if err != nil {
		return ErrRecoveryRequired
	}
	defer roots.close()
	intact := func() bool {
		return roots.intact() && rollbackRootMatches(opt, opt.Name()) &&
			rollbackRootMatches(files.backups, files.backups.Name()) && !upgradeReviewExpired(ctx)
	}
	if !intact() {
		return ErrRecoveryRequired
	}

	// Pin identities before either witness is contacted. Only fixed form
	// names and validated release digests select files. Authentication of
	// the candidate proof and complete journal precedes comparison of bytes.
	report, err := parseUpgradeReport(capability)
	if err != nil || report.Outcome != "completed" {
		return ErrRecoveryRequired
	}
	before, err := scanUpgradeJournal(data, &report)
	if err != nil {
		return ErrRecoveryRequired
	}
	last := before.records[before.attempts[len(before.attempts)-1]]
	old := proof.Installed.Agent.SHA256
	releases := interruptedReleases{opt: opt}
	pinned, err := releases.scanRecords(ctx, old, report.Plan, last, false)
	if err != nil || !pinned.targetPresent || pinned.installed[1].Size != installedUpgradeAgentSize(proof.Installed) {
		return ErrRecoveryRequired
	}
	first, err := files.scan(ctx)
	if err != nil || !intact() {
		return ErrRecoveryRequired
	}

	// The witness covers ordered proof bytes. Require our independent
	// observation to be the final one in each replay, never a prior attempt.
	observe := responder.observe
	responder.observe = func(step context.Context) (upgradeCurrentReply, error) {
		if !intact() {
			return upgradeCurrentReply{}, ErrRecoveryRequired
		}
		head, err := observe(step)
		if err != nil || !intact() || len(head.Proofs) == 0 || head.Proofs[len(head.Proofs)-1] != historical {
			return upgradeCurrentReply{}, ErrRecoveryRequired
		}
		return head, nil
	}
	if w.compareFirstReportLocked(ctx, data, s, prior, rows, reporter, capability, responder) != nil || !intact() {
		return ErrRecoveryRequired
	}
	after, err := scanUpgradeJournal(data, &report)
	if err != nil || !reflect.DeepEqual(before, after) {
		return ErrRecoveryRequired
	}

	verified, err := releases.scanRecords(ctx, old, report.Plan, last, true)
	if err != nil || verified != pinned {
		return ErrRecoveryRequired
	}
	backups, live, err := files.confirm(ctx, first)
	if err != nil {
		return ErrRecoveryRequired
	}
	updated, err := compareUpgradeFileRecords(proof, last, s.Initial, backups, live, false)
	if err != nil || len(updated) == 0 {
		return ErrRecoveryRequired
	}
	for _, replaced := range updated {
		if !replaced {
			return ErrRecoveryRequired
		}
	}
	if liveReview != nil {
		var plan upgradeJournalPlan
		if !intact() || !canonicalUpgradeRecord(last["plan.json"], &plan) ||
			liveReview.compare(ctx, proof, plan, pinned.target[1]) != nil || !intact() {
			return ErrRecoveryRequired
		}
		if _, _, err := files.confirm(ctx, first); err != nil {
			return ErrRecoveryRequired
		}
	}
	// Hashing both executables and reading the forms can outlast a
	// replacement. Recheck all release names and the terminal journal.
	final, err := releases.scanRecords(ctx, old, report.Plan, last, false)
	if err != nil || final != pinned || !intact() {
		return ErrRecoveryRequired
	}
	current, err := scanUpgradeJournal(data, &report)
	if err != nil || !reflect.DeepEqual(before, current) || !intact() {
		return ErrRecoveryRequired
	}
	return nil
}
