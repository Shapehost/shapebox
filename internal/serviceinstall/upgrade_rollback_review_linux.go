package serviceinstall

import (
	"context"
	"os"
	"reflect"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Obtain the source protocol identity, receipt digest and restored generation
// independently of DATA. The caller holds DATA and excludes service and
// namespace changes. This diagnostic never changes the signed inventory.
func (w upgradeIssuerWitness) reviewRolledBackLocked(ctx context.Context, data, opt *os.File, s upgradeCurrentSource, prior upgradeIssuerHead, rows []string, reviewed, historical string, files upgradeFormFiles, source legacyNodeSource, digest, generation string, live runningReportReview) (string, error) {
	rollback := rollbackReview{source: source, generation: generation, live: live}
	return w.checkRollbackLocked(ctx, data, opt, s, prior, rows, reviewed, historical, files, digest, &rollback)
}

func (w upgradeIssuerWitness) checkRollbackLocked(ctx context.Context, data, opt *os.File, s upgradeCurrentSource, prior upgradeIssuerHead, rows []string, reviewed, historical string, files upgradeFormFiles, digest string, rollback *rollbackReview) (string, error) {
	if opt == nil || !validHash(rollback.source.manifest) || !validHash(rollback.source.agent) || !validHash(digest) || !validHash(rollback.generation) || rollback.live.observe == nil || rollback.live.generation == nil {
		return "", ErrRecoveryRequired
	}
	retained := retainedReceiptReview{files: files, manifest: rollback.source.manifest, digest: digest, rollback: rollback}
	releases := &interruptedReleases{opt: opt, retained: &retained}
	disposition, _, err := w.reviewInterruption(ctx, data, s, prior, rows, reviewed, historical, nil, releases, false)
	if err != nil || disposition != upgradeInspectBackups || !releases.present || !rollback.confirmed || upgradeReviewExpired(ctx) {
		return "", ErrRecoveryRequired
	}
	return rollback.generation, nil
}

type rollbackReview struct {
	source     legacyNodeSource
	generation string
	live       runningReportReview
	receipt    upgradegrant.RollbackReceipt
	confirmed  bool
	finish     func(context.Context) error
}

// The issuer and inventory witness have already checked the complete
// history. Re-establish the initial archive's protocol eligibility and
// compare the observed generation with the source plus one inode change.
func (r *rollbackReview) confirm(ctx context.Context, data *os.File, s upgradeCurrentSource, j *interruptedJournal, tail upgradeInterruptedTail, installed upgradeJournalStamp, unchanged func() bool) error {
	proof := tail.Proof
	pins, err := s.initialPins(ctx, upgradeSnapshot{
		InstallIntentSHA256:  hash([]byte(j.install["intent.json"])),
		InstallReceiptSHA256: hash([]byte(j.install["complete.json"])),
	})
	var plan upgradeJournalPlan
	if err != nil || !canonicalUpgradeRecord(tail.Records["plan.json"], &plan) || !r.source.matches(pins, s.Initial, proof, plan) {
		return ErrRecoveryRequired
	}
	want := proof.Generation
	inode := r.receipt.RestoredCgroupInode
	if inode == want.CgroupInode || r.receipt.VerifiedAt.After(time.Now().UTC()) {
		return ErrRecoveryRequired
	}
	want.CgroupInode = inode
	if !want.ValidQualificationGeneration() || want.SHA256() != r.generation {
		return ErrRecoveryRequired
	}
	clean := func() bool {
		pins := upgradeJournalSnapshot{stamps: make(map[string]upgradeJournalStamp)}
		state, err := pins.open(data, "service-agent", true)
		if err != nil {
			return false
		}
		defer state.Close()
		stamp, err := lockedUpgradeDataStamp(data)
		return err == nil && stamp.Dev == proof.Host.DataDevice && stamp.Ino == proof.Host.DataInode && pins.stamps[state.Name()] == j.stamps[state.Name()] && cleanUpgradeStart(state) && upgradeAgentRecordAbsent(state, upgradeReportMarkerName) && !upgradeReviewExpired(ctx)
	}
	if !clean() || !unchanged() {
		return ErrRecoveryRequired
	}
	got, err := r.live.compareProcesses(ctx, proof.Installed, want.BootID, installed, func(g hostruntime.GenerationObservation) bool {
		return g.SHA256 == r.generation && reflect.DeepEqual(g.Generation, want)
	}, func(o runningUpgradeUnits) error {
		node, helper, forwarding := expectedStoppedUnits(proof.Installed)
		node.MainPID, node.ActiveState, node.SubState = o.nodeProcess.pid, "active", "running"
		helper.MainPID = o.process.pid
		if !o.helper.validInvocation() || o.nodeProcess.start <= o.process.start ||
			o.node.ServiceState != node || o.helper.ServiceState != helper || o.forwarding.ServiceState != forwarding ||
			o.node.control != nodeMemoryCgroup || o.helper.control != helperMemoryCgroup ||
			(proof.Installed.Forwarding == nil) != (o.forwarding.changed == 0) {
			return ErrRecoveryRequired
		}
		if r.finish != nil {
			return r.finish(ctx)
		}
		return nil
	})
	if err != nil || got != r.generation || !clean() {
		return ErrRecoveryRequired
	}
	r.confirmed = true
	return nil
}
