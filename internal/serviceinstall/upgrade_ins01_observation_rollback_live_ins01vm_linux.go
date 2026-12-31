//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package serviceinstall

import (
	"context"
	"time"

	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// While the private operator connection is active, the service can move
// from stopped through starting to running. Its helper, generation, files,
// control-plane authority and protected journal must not drift in between.
// The independent invocation listener still takes all three live samples.
func (o *ins01RollbackObserver) submit(ctx context.Context, e machines.UpgradeHeartbeatEvidence,
	submit func(context.Context, machines.UpgradeHeartbeatEvidence) error) error {
	if e.Rollback == nil || e.Forward != nil || e.Rollback.Registration != o.registration || !o.registration.Valid() ||
		!time.Now().Before(e.ReviewUntil) || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	step, cancel := context.WithCancel(ctx)
	defer cancel()
	result := make(chan error, 1)
	go func() { result <- submit(step, e) }()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case err := <-result:
			if err != nil || !o.confirmed(step) {
				return ErrRecoveryRequired
			}
			return nil
		case <-step.Done():
			<-result
			return ErrRecoveryRequired
		case <-ticker.C:
			if !o.guarded(step) || !o.sameHelper(step) || !o.files(step, false) {
				cancel()
				<-result
				return ErrRecoveryRequired
			}
		}
	}
}

// A retained selector is valid only for this exact registration. Its
// removal is legal only once a verified successful receipt exists. Once
// either fact is observed, a stale selector cannot replace it.
func (o *ins01RollbackObserver) selection(ctx context.Context) bool {
	s, err := upgradegrant.ReadRollbackSelector()
	if err != nil || upgradeReviewExpired(ctx) {
		return false
	}
	if s == nil {
		if !o.files(ctx, false) || !o.receiptMatches(o.journal.records[o.journal.attempts[0]]) {
			return false
		}
		o.retired = true
		return rollbackSelectorClear(upgradegrant.ReadRollbackSelector)
	}
	if o.retired || s.Registration() != o.registration {
		return false
	}
	if o.selector == nil {
		o.selector = s
	}
	return o.selector.Intact()
}

func (o *ins01RollbackObserver) confirmed(ctx context.Context) bool {
	if !o.guarded(ctx) || !o.files(ctx, false) || !o.selection(ctx) || !o.sameHelper(ctx) {
		return false
	}
	at, err := o.in.Intent(ctx)
	if err != nil || !at.Equal(o.proof.IntentTime) {
		return false
	}
	observed, err := nodeHealthUsec()
	if err != nil || observed < o.closed {
		return false
	}
	// The separate operator and observation service bind the synchronous
	// restart window. Check both invocations against this supervisor's pins.
	live := runningReportReview{observeRunningUpgrade, o.comparison.readRestored}
	generation, err := live.compareProcesses(ctx, o.proof.Installed, o.proof.Generation.BootID, o.releases.installed[1],
		o.generationMatches, func(u runningUpgradeUnits) error {
			if !o.helper.sameStartHelper(u) || u.nodeProcess.start <= o.helper.process.start ||
				u.node.started < o.helper.helper.started || u.node.started > observed || !o.owns(ctx, u.process) {
				return ErrRecoveryRequired
			}
			o.units = u
			return nil
		})
	if err != nil || generation != o.generation || !o.files(ctx, false) || !o.selection(ctx) {
		return false
	}
	id, seq, err := o.identity()
	if err != nil || seq != o.registration.Sequence || id.file.Dev != o.before.file.Dev || id.file.Ino == o.before.file.Ino ||
		id.state.Dev != o.before.state.Dev || id.state.Ino != o.before.state.Ino || !o.guarded(ctx) {
		return false
	}
	after, err := observeRunningUpgrade(ctx, o.proof.Installed, o.proof.Installed.Agent.SHA256)
	return err == nil && after == o.units && o.owns(ctx, after.process) && o.state.intact(o.proof) && !upgradeReviewExpired(ctx)
}

// The writer may finish while the operator verifies its archived reply.
// A receipt is optional during coordination, but never trust a malformed,
// forward, failed or mismatched one. Inspect the retained target separately
// from the live service files, which must all describe the original source.
func (o *ins01RollbackObserver) receiptMatches(records map[string]string) bool {
	reg := o.registration
	var r upgradegrant.RollbackReceipt
	if !reg.Valid() || !canonicalUpgradeRecord(records["receipt.json"], &r) || !r.Valid() || r.Binding != reg.Binding ||
		len(records) != len(r.Stages)+2 || r.LastStageSHA256 != reg.RollbackIntentSHA256 ||
		r.LastStageSHA256 != hash([]byte(records["rollback_intent.json"])) || r.RestoredCgroupInode != o.inode ||
		!r.VerifiedAt.Before(reg.Expires) || r.VerifiedAt.After(time.Now()) ||
		r.Evidence.ToGenerationSHA256 != reg.Generation ||
		!r.Evidence.StageTimes[len(r.Stages)-1].Equal(reg.RollbackIntent) {
		return false
	}
	pins := upgradeHistoryPins{manifestSHA256: o.sourceManifest,
		installedPreflightSHA256: hash([]byte(o.forms.files[1][configRoot+"/preflight.json"].body))}
	if !pins.matchesRollback(o.proof, o.plan.Binding, &r) || !matchesReceiptForms(r.Evidence.Files, o.forms) {
		return false
	}
	target, ok := upgradedPlan(o.proof.Installed, o.proof.Manifest)
	if !ok {
		return false
	}
	file := r.Evidence.Files[len(r.Evidence.Files)-1]
	agent := o.releases.target[1]
	return file == (upgradegrant.ReceiptFile{Path: installedAgentPath(target), SHA256: o.in.TargetSHA256,
		Mode: 0555, Device: agent.Dev, Inode: agent.Ino}) && agent.Size == o.plan.Binding.TargetAgentSize
}
