package serviceinstall

import (
	"context"
	"os"
	"reflect"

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
	if opt == nil || rollback == nil || !validHash(digest) || !validHash(rollback.generation) || rollback.live.observe == nil || rollback.live.generation == nil {
		return "", ErrRecoveryRequired
	}
	manifest, agent := rollback.source.manifest, rollback.source.agent
	if rollback.modern != nil {
		m := *rollback.modern
		if rollback.source != (legacyNodeSource{}) || m.observe == nil || m.operator == nil ||
			!s.boundedPins() || m.source != s.modernSource(m.source.manifest) {
			return "", ErrRecoveryRequired
		}
		if m.selector == nil {
			m.selector = upgradegrant.ReadRollbackSelector
		}
		rollback.modern = &m
		manifest, agent = m.source.manifest, m.source.agent
	}
	if !validHash(manifest) || !validHash(agent) {
		return "", ErrRecoveryRequired
	}
	retained := retainedReceiptReview{files: files, manifest: manifest, digest: digest, rollback: rollback}
	releases := &interruptedReleases{opt: opt, retained: &retained}
	disposition, _, err := w.reviewInterruption(ctx, data, s, prior, rows, reviewed, historical, nil, releases, false)
	if err != nil || disposition != upgradeInspectBackups || !releases.present || !rollback.confirmed || upgradeReviewExpired(ctx) {
		return "", ErrRecoveryRequired
	}
	return rollback.generation, nil
}

// The retained restart window and control-plane observation must come
// from separate protected stores. Neither reader takes installer hints.
type modernRollbackReview struct {
	source   modernNodeSource
	observe  func(context.Context) (rollbackWitnessEvidence, error)
	operator func(context.Context) (upgradegrant.RollbackHeartbeatConfirmation, error)
	selector func() (*upgradegrant.RollbackSelector, error)
}

type rollbackReview struct {
	modern     *modernRollbackReview
	source     legacyNodeSource
	generation string
	live       runningReportReview
	receipt    upgradegrant.RollbackReceipt
	confirmed  bool
	finish     func(context.Context) error
}

// Select the protocol from the authenticated predecessor. After a
// completed upgrade that release can differ from the original install.
func (r *rollbackReview) confirm(ctx context.Context, data *os.File, s upgradeCurrentSource, pins upgradeHistoryPins, head upgradeIssuerHead, historical string, j *interruptedJournal, tail upgradeInterruptedTail, installed upgradeJournalStamp, unchanged func() bool) error {
	proof := tail.Proof
	var plan upgradeJournalPlan
	if !canonicalUpgradeRecord(tail.Records["plan.json"], &plan) || !pins.matchesRollback(proof, plan.Binding, &r.receipt) {
		return ErrRecoveryRequired
	}
	m := r.modern
	if pins.sourceWithoutCompat {
		if m != nil || !r.source.matches(pins, s.Initial, proof, plan) {
			return ErrRecoveryRequired
		}
	} else if m == nil || !m.source.matches(pins, proof, plan) || !r.receipt.VerifiedAt.Before(proof.CertificateExpires) {
		return ErrRecoveryRequired
	}
	want := proof.Generation
	want.CgroupInode = r.receipt.RestoredCgroupInode
	if r.receipt.Evidence.ToGenerationSHA256 != r.generation {
		return ErrRecoveryRequired
	}
	clean := func() bool {
		if m != nil {
			if selector, err := m.selector(); err != nil || selector != nil {
				return false
			}
		}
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
		var before rollbackWitnessEvidence
		if m != nil {
			e, err := m.observe(ctx)
			w := e.window
			if err != nil || upgradeReviewExpired(ctx) || e.historical != historical || e.receipt != tail.Records["receipt.json"] ||
				e.generation != r.generation || !e.validObservation(s.NodeID, proof.HeadReceiptSHA256) ||
				w.bootID != o.bootID || w.invocation != o.node.invocation || w.pid != o.node.MainPID || w.started != o.node.started ||
				!(rollbackSnapshotSigner{operator: m.operator}).confirms(ctx, false, head, e) {
				return ErrRecoveryRequired
			}
			before = e
		}
		if r.finish != nil && r.finish(ctx) != nil {
			return ErrRecoveryRequired
		}
		if m != nil {
			if upgradeReviewExpired(ctx) {
				return ErrRecoveryRequired
			}
			after, err := m.observe(ctx)
			if err != nil || after != before || !(rollbackSnapshotSigner{operator: m.operator}).confirms(ctx, false, head, after) {
				return ErrRecoveryRequired
			}
		}
		return nil
	})
	if err != nil || got != r.generation || !clean() {
		return ErrRecoveryRequired
	}
	r.confirmed = true
	return nil
}
