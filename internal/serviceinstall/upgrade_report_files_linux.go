package serviceinstall

import (
	"bytes"
	"context"
	"os"
	"reflect"
	"slices"
	"time"
)

// A private comparison of two histories and a live observation. This
// still lacks transport identity and an authenticated heartbeat.
// Never use this projection alone to acknowledge or record completion.
type runningReportEvidence struct {
	issuer                                                                     upgradeReportIssuerEvidence
	node, capabilitySHA256, grantID, fromReceipt, sourceGeneration, generation string
	intentTime                                                                 time.Time
}

type inspectRunningReport func(context.Context, runningReportEvidence) error

// compareFirstReportFilesLocked is an offline comparison against independently
// pinned roots. The caller retains the DATA lock and excludes namespace and
// service changes. These observations cannot establish file identities at
// receipt creation, running process health, or permission to acknowledge.
func (w upgradeIssuerWitness) compareFirstReportFilesLocked(ctx context.Context, data, opt *os.File, s upgradeCurrentSource, prior upgradeIssuerHead, rows []string, reporter string, capability []byte, responder upgradeCurrentResponder, files upgradeFormFiles, historical string) error {
	return w.reviewFirstReportLocked(ctx, data, opt, s, prior, rows, reporter, capability, responder, files, historical, nil, nil)
}

// The caller must additionally exclude service and namespace changes on
// the installed host. A successful comparison still leaves delivery pending.
func (w upgradeIssuerWitness) inspectRunningFirstReportLocked(ctx context.Context, data, opt *os.File, s upgradeCurrentSource, prior upgradeIssuerHead, rows []string, reporter string, capability []byte, responder upgradeCurrentResponder, files upgradeFormFiles, historical string, inspect inspectRunningReport) error {
	if inspect == nil || opt == nil || opt.Name() != "/opt" || files.units == nil || files.units.Name() != TeardownUnitDir ||
		files.config == nil || files.config.Name() != configRoot {
		return ErrRecoveryRequired
	}
	live := runningReportReview{observeRunningUpgrade, runningHelperGeneration}
	return w.reviewFirstReportLocked(ctx, data, opt, s, prior, rows, reporter, capability, responder, files, historical, &live, inspect)
}

func (w upgradeIssuerWitness) reviewFirstReportLocked(ctx context.Context, data, opt *os.File, s upgradeCurrentSource, prior upgradeIssuerHead, rows []string, reporter string, capability []byte, responder upgradeCurrentResponder, files upgradeFormFiles, historical string, liveReview *runningReportReview, inspect inspectRunningReport) error {
	var proof upgradeHistoricalProof
	if (liveReview == nil) != (inspect == nil) || len(capability) > 16<<10 || len(rows) > 1024 ||
		upgradeReviewExpired(ctx) || reporter != s.NodeID || responder.observe == nil || opt == nil ||
		files.units == nil || files.config == nil || files.backups == nil || len(historical) > 128<<10 ||
		decode([]byte(historical), &proof) != nil || proof.NodeID != reporter ||
		files.forwarding != (proof.Installed.Forwarding != nil) {
		return ErrRecoveryRequired
	}
	originalCapability, originalRows := capability, rows
	capability, rows = bytes.Clone(capability), slices.Clone(rows)
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	roots, err := lockUpgradeServiceRoots(data, files.units, files.config, files.units.Name(), files.config.Name())
	if err != nil {
		return ErrRecoveryRequired
	}
	defer roots.close()
	intact := func() bool {
		return bytes.Equal(originalCapability, capability) && slices.Equal(originalRows, rows) && roots.intact() && rollbackRootMatches(opt, opt.Name()) &&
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
	issuer, err := w.reviewFirstReportIssuerLocked(ctx, data, s, prior, rows, reporter, capability, responder)
	if err != nil || issuer.Report != report || issuer.Receipt != last["receipt.json"] || !intact() {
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
	var result runningReportEvidence
	var processes runningUpgradeUnits
	if liveReview != nil {
		var plan upgradeJournalPlan
		if !intact() || !canonicalUpgradeRecord(last["plan.json"], &plan) {
			return ErrRecoveryRequired
		}
		generation, err := liveReview.compareDuring(ctx, proof, plan, pinned.target[1], func(sample runningUpgradeUnits) error {
			processes = sample
			return nil
		})
		if err != nil || !intact() {
			return ErrRecoveryRequired
		}
		var receipt upgradeJournalReceipt
		if !canonicalUpgradeRecord(issuer.Receipt, &receipt) ||
			compareCompletionFiles(receipt, pinned.target[1], first, generation, plan.Binding.TargetAgentSHA256) != nil {
			return ErrRecoveryRequired
		}
		result = runningReportEvidence{issuer: issuer, node: reporter, capabilitySHA256: hash(capability), grantID: plan.Authorization.Payload.ID,
			fromReceipt: plan.Binding.FromReceiptSHA256, sourceGeneration: plan.Binding.GenerationSHA256, generation: generation, intentTime: proof.IntentTime}
	}
	// Recheck all names and identities on both sides of the synchronous
	// inspector. It can block on storage while the service roots are held.
	unchanged := func() bool {
		if !intact() {
			return false
		}
		if liveReview != nil {
			if _, _, err := files.confirm(ctx, first); err != nil {
				return false
			}
		}
		final, err := releases.scanRecords(ctx, old, report.Plan, last, false)
		if err != nil || final != pinned || !intact() {
			return false
		}
		current, err := scanUpgradeJournal(data, &report)
		return err == nil && reflect.DeepEqual(before, current) && intact()
	}
	if !unchanged() {
		return ErrRecoveryRequired
	}
	if inspect == nil {
		return nil
	}
	if inspect(ctx, result) != nil || !intact() {
		return ErrRecoveryRequired
	}
	// A receipt may already have committed. Observation loss withholds
	// confirmation. Keep the marker and all original evidence for retry.
	installed, ok := upgradedPlan(proof.Installed, proof.Manifest)
	if !ok {
		return ErrRecoveryRequired
	}
	sameProcesses := func() bool {
		current, err := liveReview.observe(ctx, installed, installed.Agent.SHA256)
		return err == nil && current == processes && intact()
	}
	if !sameProcesses() {
		return ErrRecoveryRequired
	}
	// A surviving helper can report a different generation. Bracket the
	// second read and the file scan with the original process identities.
	current, err := liveReview.generation(ctx, processes.process.pid)
	if err != nil || !current.Valid() || current.SHA256 != result.generation || !unchanged() || !sameProcesses() {
		return ErrRecoveryRequired
	}
	return nil
}
