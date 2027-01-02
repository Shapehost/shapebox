package serviceinstall

import (
	"context"
	"encoding/json"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// The caller authenticates the original installation, history and receipt,
// retains DATA and service-root locks, and excludes service/namespace changes
// through guard. This only observes the already running restored source.
func verifyRebootRunning(ctx context.Context, proof upgradeHistoricalProof, plan upgradeJournalPlan, receipt upgradegrant.RebootRollbackReceipt, preflight string, source upgradeJournalStamp, guard func(context.Context) error) error {
	r := rebootRunningReader{
		live:  runningReportReview{observeRunningUpgrade, runningHelperGeneration},
		mount: observeRebootDataMount, processes: withRunningProcesses, disabled: checkDisabledUpgrade,
	}
	return r.verify(ctx, proof, plan, receipt, preflight, source, guard)
}

type rebootRunningReader struct {
	live      runningReportReview
	mount     func(context.Context, upgradeHelperProcess, Plan, string) (rebootDataMount, error)
	processes func(context.Context, int, int, func() (runningUpgradeUnits, error)) (runningUpgradeUnits, error)
	disabled  func(context.Context) error
}

func (r rebootRunningReader) verify(ctx context.Context, proof upgradeHistoricalProof, plan upgradeJournalPlan, receipt upgradegrant.RebootRollbackReceipt, preflight string, source upgradeJournalStamp, guard func(context.Context) error) error {
	if upgradeReviewExpired(ctx) || guard == nil || r.live.observe == nil || r.live.generation == nil || r.mount == nil || r.processes == nil || r.disabled == nil ||
		!receipt.Valid() || proof.Installed.Config.Installer.EnableService || proof.Installed.Config.ResourceEnvelope || proof.Installed.Forwarding != nil ||
		source.Dev == 0 || source.Ino == 0 || source.Size <= 0 || source.Size > 512<<20 || source.Size != installedUpgradeAgentSize(proof.Installed) ||
		receipt.PreviousBootID != proof.Generation.BootID || receipt.Evidence.FromGenerationSHA256 != proof.Generation.SHA256() ||
		receipt.Binding.FromReceiptSHA256 != proof.HeadReceiptSHA256 || receipt.Binding.AuthorizationSHA256 != plan.Binding.AuthorizationSHA256 ||
		receipt.Evidence.ToManifestSHA256 != plan.Binding.ManifestSHA256 || !receipt.Evidence.StageTimes[0].Equal(proof.IntentTime) {
		return ErrRecoveryRequired
	}
	raw, err := json.Marshal(plan)
	if err != nil || hash(raw) != receipt.Binding.PlanSHA256 {
		return ErrRecoveryRequired
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	check := func(step context.Context) bool {
		return !upgradeReviewExpired(step) && guard(step) == nil && !upgradeReviewExpired(step)
	}
	if !check(ctx) || r.disabled(ctx) != nil || !check(ctx) {
		return ErrRecoveryRequired
	}
	first, err := r.live.observe(ctx, proof.Installed, proof.Installed.Agent.SHA256)
	if err != nil || !rebootRunningMatches(first, proof.Installed, receipt, source) || !check(ctx) {
		return ErrRecoveryRequired
	}
	// Retain both pidfds across both complete observations, including the
	// final independent disabled-state and protected-file checks.
	confirmed, err := r.processes(ctx, first.node.MainPID, first.helper.MainPID, func() (runningUpgradeUnits, error) {
		var originalMount rebootDataMount
		var originalGeneration string
		for pass := 0; pass < 2; pass++ {
			if !check(ctx) {
				return runningUpgradeUnits{}, ErrRecoveryRequired
			}
			mount, err := r.mount(ctx, first.process, proof.Installed, receipt.BootID)
			if err != nil || !mount.valid() || pass != 0 && mount != originalMount || !check(ctx) {
				return runningUpgradeUnits{}, ErrRecoveryRequired
			}
			reader := runningReportReview{
				observe: func(step context.Context, installed Plan, digest string) (runningUpgradeUnits, error) {
					if !check(step) {
						return runningUpgradeUnits{}, ErrRecoveryRequired
					}
					u, err := r.live.observe(step, installed, digest)
					if err != nil || u != first || !rebootRunningMatches(u, proof.Installed, receipt, source) || !check(step) {
						return runningUpgradeUnits{}, ErrRecoveryRequired
					}
					return u, nil
				},
				generation: func(step context.Context, pid int) (hostruntime.GenerationObservation, error) {
					if pid != first.process.pid || !check(step) {
						return hostruntime.GenerationObservation{}, ErrRecoveryRequired
					}
					g, err := r.live.generation(step, pid)
					if err != nil || !g.Valid() || g.SHA256 != receipt.Evidence.ToGenerationSHA256 || !check(step) {
						return hostruntime.GenerationObservation{}, ErrRecoveryRequired
					}
					return g, nil
				},
			}
			generation, err := reader.compareProcesses(ctx, proof.Installed, receipt.BootID, source, func(g hostruntime.GenerationObservation) bool {
				raw, err := json.Marshal(g)
				if err != nil || pass != 0 && string(raw) != originalGeneration ||
					compareRebootGenerationAtMount(proof, plan, g, receipt.BootID, first.cgroupDevice, first.cgroupInode, preflight, mount.id) != nil {
					return false
				}
				if pass == 0 {
					originalGeneration = string(raw)
				}
				return check(ctx)
			}, nil)
			if err != nil || generation != receipt.Evidence.ToGenerationSHA256 || !check(ctx) {
				return runningUpgradeUnits{}, ErrRecoveryRequired
			}
			again, err := r.mount(ctx, first.process, proof.Installed, receipt.BootID)
			if err != nil || again != mount || !check(ctx) {
				return runningUpgradeUnits{}, ErrRecoveryRequired
			}
			originalMount = mount
		}
		if !check(ctx) || r.disabled(ctx) != nil || !check(ctx) {
			return runningUpgradeUnits{}, ErrRecoveryRequired
		}
		return first, nil
	})
	if err != nil || confirmed != first || !check(ctx) {
		return ErrRecoveryRequired
	}
	return nil
}

func rebootRunningMatches(u runningUpgradeUnits, installed Plan, receipt upgradegrant.RebootRollbackReceipt, source upgradeJournalStamp) bool {
	if u.bootID != receipt.BootID || u.cgroupDevice == 0 || u.cgroupInode != receipt.RestoredCgroupInode || u.nodeInode == 0 || u.supervisorInode == 0 ||
		!u.helper.validInvocation() || !u.node.validInvocation() || u.helper.invocation != receipt.HelperInvocation || u.node.invocation != receipt.NodeInvocation ||
		u.helper.MainPID <= 1 || u.node.MainPID <= 1 || u.helper.MainPID == u.node.MainPID ||
		u.process.pid != u.helper.MainPID || u.nodeProcess.pid != u.node.MainPID || !u.process.pinned() || !u.nodeProcess.pinned() ||
		u.process.executable != source || u.nodeProcess.executable != source ||
		u.process.digest != installed.Agent.SHA256 || u.nodeProcess.digest != installed.Agent.SHA256 ||
		u.helper.control != helperMemoryCgroup || u.node.control != nodeMemoryCgroup || u.forwarding != (upgradeUnitObservation{}) {
		return false
	}
	node, helper, _ := expectedStoppedUnits(installed)
	node.MainPID, node.ActiveState, node.SubState = u.node.MainPID, "active", "running"
	helper.MainPID = u.helper.MainPID
	return node.UnitFileState == "disabled" && helper.UnitFileState == "disabled" && u.node.ServiceState == node && u.helper.ServiceState == helper
}
