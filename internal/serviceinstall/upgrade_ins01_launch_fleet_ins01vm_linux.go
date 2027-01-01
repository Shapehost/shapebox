//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01fleet && !ins01rollback

package serviceinstall

import (
	"context"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// INS01ForwardRuntimeReport is private rehearsal evidence. The ordinary
// terminal, signed journal records and service protocols do not include it.
type INS01ForwardRuntimeReport struct {
	Version                   int
	PlanSHA256, ReceiptSHA256 string
	Source, Target            INS01RuntimeSample
}

// Only the supervisor writes before and after the concurrent observer.
// The observer retains its own measurement once. The result is read after
// joining both goroutines and checking the ordinary terminal and all closes.
type ins01ForwardFleet struct {
	before   INS01RuntimeSample
	units    runningUpgradeUnits
	reg      upgradegrant.HeartbeatRegistration
	repeated bool
	report   INS01ForwardRuntimeReport
}

// INS01LaunchFleet is the opt-in ci.4 to ci.5 fixture. Keep the two runtime
// reads outside the generation and qualification exchanges. Neither read
// requests a probe, a service job or an extension to the launch deadline.
func INS01LaunchFleet(ctx context.Context, in INS01LaunchInput) (upgradegrant.Terminal, INS01ForwardRuntimeReport, string) {
	var f ins01ForwardFleet
	in.recorder = &f
	out, why := INS01Launch(ctx, in)
	if why != "" {
		return upgradegrant.Terminal{}, INS01ForwardRuntimeReport{}, why
	}
	if !out.Valid() || f.report.Version != 1 || f.report.PlanSHA256 != out.Plan || f.report.ReceiptSHA256 != out.Receipt ||
		f.report.Source.GenerationSHA256 != in.Enrolled.Generation || f.report.Target.GenerationSHA256 != f.reg.Generation ||
		upgradeReviewExpired(ctx) {
		return upgradegrant.Terminal{}, INS01ForwardRuntimeReport{}, "launch-fleet-result"
	}
	return out, f.report, ""
}

func (f *ins01ForwardFleet) source(ctx context.Context, d *ins01LaunchDraft) error {
	if d == nil || *f != (ins01ForwardFleet{}) {
		return ErrRecoveryRequired
	}
	before, err := d.sourceRuntimeSample(ctx, d.source, d.scope.generation)
	if err != nil {
		return ErrRecoveryRequired
	}
	f.before = before
	return nil
}

// Copy only. The heartbeat and qualification exchanges have their own
// validation and must not wait on fixture I/O or a new barrier.
func (f *ins01ForwardFleet) confirmed(live runningUpgradeUnits, r upgradegrant.HeartbeatRegistration) {
	if f.reg != (upgradegrant.HeartbeatRegistration{}) {
		f.repeated = true
		return
	}
	f.reg, f.units = r, live
}

func (f *ins01ForwardFleet) hasTarget() bool {
	r, live := f.reg, f.units
	return !f.repeated && f.before.ObservedUsec != 0 && r.Valid() &&
		r.SourceGeneration == f.before.GenerationSHA256 && r.Generation != r.SourceGeneration &&
		r.TargetManifest == ins01LaunchTarget && r.TargetHelper == ins01LaunchAgent &&
		live.helper.validInvocation() && live.node.validInvocation() && live.process.digest == r.TargetHelper &&
		live.nodeProcess.digest == r.TargetHelper && live.cgroupInode != 0 && live.cgroupInode != f.before.Groups[2].Inode
}

func (f *ins01ForwardFleet) target(ctx context.Context, d *ins01LaunchDraft, out upgradegrant.Terminal) error {
	e, j, err := d.runtimeEvidence(ctx)
	r := f.reg
	if err != nil || f.report != (INS01ForwardRuntimeReport{}) || !out.Valid() || !f.hasTarget() || r.Pending != out.Pending() ||
		r.Node != d.scope.node || r.Certificate != d.in.enrolled || out.Plan != d.reviewed || hash([]byte(d.next.Plan)) != d.reviewed ||
		r.Pending.Authorization != j.Binding.AuthorizationSHA256 || r.SourceGeneration != d.scope.generation ||
		r.TargetManifest != j.Binding.ManifestSHA256 || r.TargetHelper != j.Binding.TargetAgentSHA256 ||
		f.units.process.executable.Size != j.Binding.TargetAgentSize {
		return ErrRecoveryRequired
	}
	// Project the active installation from the original immutable observation
	// and authenticated manifest. Compare to the generation measured at the
	// confirmed heartbeat, without modifying either signed input.
	e, err = ins01ForwardRuntimeTarget(e, j, r, f.units.cgroupInode)
	if err != nil {
		return ErrRecoveryRequired
	}
	after, err := d.readRuntimeSample(ctx, e, f.units, r.Generation)
	if err != nil || !f.matchesTarget(d, e.Installed.Digest, after) || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	f.report = INS01ForwardRuntimeReport{Version: 1, PlanSHA256: out.Plan, ReceiptSHA256: out.Receipt, Source: f.before, Target: after}
	return nil
}

func ins01ForwardRuntimeTarget(e upgradePlanEvidence, j upgradeJournalPlan, r upgradegrant.HeartbeatRegistration, inode uint64) (upgradePlanEvidence, error) {
	want, err := expectedUpgradeGeneration(j, upgradeHistoricalProof{upgradePlanEvidence: e, IntentTime: r.Intent}, false, inode)
	if err != nil || !want.ValidQualificationGeneration() || want.SHA256() != r.Generation || want.HelperSHA256 != r.TargetHelper {
		return upgradePlanEvidence{}, ErrRecoveryRequired
	}
	target, ok := upgradedPlan(e.Installed, e.Manifest)
	if !ok || target.Agent.SHA256 != want.HelperSHA256 || target.Digest == e.Installed.Digest {
		return upgradePlanEvidence{}, ErrRecoveryRequired
	}
	e.Installed, e.Generation = target, want
	return e, nil
}

func (f *ins01ForwardFleet) matchesTarget(d *ins01LaunchDraft, target string, after INS01RuntimeSample) bool {
	a := f.before
	return a.ObservationSHA256 == d.scope.observation && a.InstallationSHA256 == d.scope.installation &&
		a.GenerationSHA256 == f.reg.SourceGeneration && a.ExecutableSHA256 == ins01CycleAgent &&
		after.InstallationSHA256 == target && after.InstallationSHA256 != a.InstallationSHA256 &&
		after.GenerationSHA256 == f.reg.Generation && after.ExecutableSHA256 == ins01LaunchAgent &&
		a.sameRuntimeControls(after, d.source, f.units)
}
