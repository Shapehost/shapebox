package serviceinstall

import (
	"context"
	"os"
	"reflect"
	"time"
)

// checkLockedNext is a read-only rehearsal. The operator supplies a protected
// DATA path and pinned /opt descriptor independently of the proposal.
// The lock ends with this review. Success cannot authorize a later write.
func (w upgradeIssuerWitness) checkLockedNext(ctx context.Context, path string, opt *os.File, s upgradeCurrentSource, prior upgradeIssuerHead, rows []string, next upgradeProposal, reviewed string, observe func(context.Context) (upgradeGenesisObservation, error)) error {
	if next.Review != "" {
		return ErrRecoveryRequired
	}
	return w.checkLockedProposal(ctx, path, opt, s, prior, rows, next, reviewed, nil, observe)
}

// The operator supplies these separately from the proposal. DocumentSHA256
// is the reviewed outer plan_sha256, distinct from the private journal pin.
type upgradeProjectionApproval struct {
	Release          upgradeReleasePin
	Acknowledgements upgradeAcknowledgements
	DocumentSHA256   string
}

func (w upgradeIssuerWitness) checkLockedProjectedNext(ctx context.Context, path string, opt *os.File, s upgradeCurrentSource, prior upgradeIssuerHead, rows []string, next upgradeProposal, reviewed string, approval upgradeProjectionApproval, observe func(context.Context) (upgradeGenesisObservation, error)) error {
	if next.Review == "" || len(next.Review) > maxUpgradeReview {
		return ErrRecoveryRequired
	}
	return w.checkLockedProposal(ctx, path, opt, s, prior, rows, next, reviewed, &approval, observe)
}

// Keep the same DATA lock across projection reconstruction, both witness
// challenges, the live probe and the final journal comparison.
func (w upgradeIssuerWitness) checkLockedProposal(ctx context.Context, path string, opt *os.File, s upgradeCurrentSource, prior upgradeIssuerHead, rows []string, next upgradeProposal, reviewed string, approval *upgradeProjectionApproval, observe func(context.Context) (upgradeGenesisObservation, error)) error {
	if upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	data, err := lockData(path)
	if err != nil {
		return ErrRecoveryRequired
	}
	defer data.Close()
	return w.withLockedProposal(ctx, data, opt, s, prior, rows, next, reviewed, approval, observe, nil)
}

// A write continuation requires both operator pins. It borrows the same
// DATA lock synchronously and uses the caller's separate apply deadline.
func (w upgradeIssuerWitness) withLockedProposal(ctx context.Context, data, opt *os.File, s upgradeCurrentSource, prior upgradeIssuerHead, rows []string, next upgradeProposal, reviewed string, approval *upgradeProjectionApproval, observe func(context.Context) (upgradeGenesisObservation, error), run func(*upgradeJournalSnapshot, upgradePlanEvidence, upgradeHistoryPins, upgradeReplayHistory) error) error {
	return w.reviewLockedProposal(ctx, data, opt, s, prior, rows, next, reviewed, approval, observe, run, nil)
}

// An inspection receives facts from the verified history, never a write
// continuation, lock, replay handle or credential. Discard these facts if
// either the review or its enclosing owner checks fail.
type lockedProposalFacts struct {
	pins      upgradeHistoryPins
	head      upgradeIssuerHead
	signature string
}

type lockedProposalContinuation func(*upgradeJournalSnapshot, upgradePlanEvidence, upgradeHistoryPins, upgradeReplayHistory) error

func (w upgradeIssuerWitness) reviewLockedProposal(ctx context.Context, data, opt *os.File, s upgradeCurrentSource, prior upgradeIssuerHead, rows []string, next upgradeProposal, reviewed string, approval *upgradeProjectionApproval, observe func(context.Context) (upgradeGenesisObservation, error), run lockedProposalContinuation, facts *lockedProposalFacts) error {
	if data == nil || next.history != nil || run != nil && facts != nil ||
		(run != nil || facts != nil) && (approval == nil || next.Review == "") {
		return ErrRecoveryRequired
	}
	var history upgradeHistoryPins
	if run != nil || facts != nil {
		next.history = &history
	}
	if approval != nil {
		owned := *approval
		approval = &owned
	}
	if upgradeReviewExpired(ctx) || observe == nil || next.Clock == nil || len(next.Observation) > 128<<10 || len(next.Plan) > maxJSON {
		return ErrRecoveryRequired
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var plan upgradeJournalPlan
	var evidence upgradePlanEvidence
	if !canonicalUpgradeRecord(next.Plan, &plan) || hash([]byte(next.Plan)) != reviewed || decode([]byte(next.Observation), &evidence) != nil || evidence.Host.DataDir != data.Name() {
		return ErrRecoveryRequired
	}
	root, err := lockedUpgradeDataStamp(data)
	if err != nil || root.Dev != evidence.Host.DataDevice || root.Ino != evidence.Host.DataInode {
		return ErrRecoveryRequired
	}
	// Stream the rollback binary before and after the callbacks. Reopen
	// the named path after each hash to catch a detached release tree.
	destination := func(verify bool) (upgradeDestinationStamps, error) {
		return upgradeDestination(ctx, opt, evidence.Installed, plan.Binding.TargetAgentSHA256, verify)
	}
	expected, err := destination(true)
	if err != nil {
		return ErrRecoveryRequired
	}
	intact := func(verify bool) bool {
		current, err := destination(verify)
		return err == nil && current == expected
	}
	if !intact(false) {
		return ErrRecoveryRequired
	}
	before, err := scanUpgradeJournal(data, nil)
	if err != nil || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	timer := upgradeReviewClock{clock: next.Clock}
	next.Clock = timer.sample
	// A historical observation can be internally consistent but stale.
	// Recheck the running helper and enrolled node between both pairs of
	// challenges. Consume buffers before the next callback can reuse them.
	var settled upgradeReplayHistory
	scan := func(snapshot upgradeSnapshot, verify verifyUpgradeRecords) (upgradeConsumption, error) {
		pins := upgradeJournalPins{snapshot.InstallIntentSHA256, snapshot.InstallReceiptSHA256, snapshot.HeadSHA256}
		used, replay, err := replayUpgradeJournal(data, pins, verify, nil, before)
		if err != nil || upgradeReviewExpired(ctx) {
			return nil, ErrRecoveryRequired
		}
		start := next.Clock()
		if start.IsZero() || upgradeReviewExpired(ctx) {
			return nil, ErrRecoveryRequired
		}
		o, err := observe(ctx)
		at := o.Host.ObservedAt.Round(0)
		if err != nil || upgradeReviewExpired(ctx) || at.Before(start) || at.Before(evidence.Host.ObservedAt) ||
			o.NodeID != s.NodeID || o.RuntimeTrustSHA256 != hash(evidence.RuntimeTrust) ||
			!o.CertificateExpires.Equal(evidence.CertificateExpires) || !o.Helper.Valid() ||
			o.Helper.SHA256 != plan.Binding.GenerationSHA256 || o.Host.DataDevice != root.Dev || o.Host.DataInode != root.Ino ||
			checkUpgradeHost(evidence.Installed, o.Host, o.Helper.Generation, o.CertificateExpires, at) != nil {
			return nil, ErrRecoveryRequired
		}
		if end := next.Clock(); end.Before(at) || upgradeReviewExpired(ctx) {
			return nil, ErrRecoveryRequired
		}
		settled = replay
		return used, nil
	}
	var head upgradeIssuerHead
	if approval == nil {
		_, err = w.verifyNext(ctx, s, scan, prior, rows, next, reviewed)
	} else {
		head, err = w.verifyProjectedNext(ctx, s, scan, prior, rows, next, approval.Release, approval.Acknowledgements, reviewed, approval.DocumentSHA256)
	}
	if err != nil || !intact(true) {
		return ErrRecoveryRequired
	}
	// The issuer, journal and clock callbacks span more than the scanner's
	// own double read. Compare identities as well as file contents.
	after, err := scanUpgradeJournal(data, nil)
	if !intact(false) {
		return ErrRecoveryRequired
	}
	final, statErr := lockedUpgradeDataStamp(data)
	if err != nil || statErr != nil || root != final || !reflect.DeepEqual(before, after) || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	if timer.check(ctx, plan.Authorization.Payload.ExpiresAt, evidence.CertificateExpires) != nil {
		return ErrRecoveryRequired
	}
	if facts != nil {
		// verifyProjectedNext compared this entire sealed document with a
		// reconstruction from the authenticated candidate archive. Use its
		// signature digest only after the final issuer challenge succeeded.
		var doc upgradeReviewProjection
		if decode([]byte(next.Review), &doc) != nil || !history.matches(evidence) || upgradeReviewExpired(ctx) {
			return ErrRecoveryRequired
		}
		*facts = lockedProposalFacts{pins: history, head: head, signature: doc.Release.SignatureSHA256}
		return nil
	}
	if run == nil {
		return nil
	}
	if !history.matches(evidence) {
		return ErrRecoveryRequired
	}
	return run(after, evidence, history, settled)
}
