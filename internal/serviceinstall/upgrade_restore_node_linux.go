package serviceinstall

import (
	"context"
	"encoding/json"
	"reflect"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// Compare only after independently establishing an acknowledgement-free
// source. A missing acknowledgement cannot select this review or permit a
// restart. The caller retains the installer locks and the stage 1 evidence.
func (b nodeHealthBaseline) reviewLegacy(ctx context.Context, proof upgradeHistoricalProof, plan upgradeJournalPlan, helper stoppedUpgradeUnits, generation string, reader nodeHealthReader, live runningReportReview) (string, error) {
	p := proof.Installed
	auth, err := json.Marshal(plan.Authorization)
	if err != nil || plan.Version != 1 || validateUpgradePlanAuthority(plan.Binding, auth, proof.upgradePlanEvidence, proof.IntentTime) != nil || proof.Compat.Record.HelperStartWritesState || proof.Generation.ResourceEnvelope != nil || p.Config.ResourceEnvelope ||
		!helper.helper.validInvocation() || !validHash(generation) || helper.bootID != proof.Generation.BootID || !helper.process.pinned() || helper.process.digest != p.Agent.SHA256 || helper.process.digest != proof.Generation.HelperSHA256 || !helper.validServices(p, helper.process.pid) || !helper.sameStoppedStart(helper, proof.Host.MemoryTotalBytes) || helper.helper.changed > b.from || helper.node.changed > b.from || helper.forwarding.changed > b.from {
		return "", ErrRecoveryRequired
	}
	accept := func(g hostruntime.GenerationObservation) bool {
		want := proof.Generation
		if g.SHA256 != generation || !g.Generation.ValidQualificationGeneration() || g.Generation.CgroupInode == want.CgroupInode {
			return false
		}
		want.CgroupInode = g.Generation.CgroupInode
		return reflect.DeepEqual(want, g.Generation)
	}
	check := func(step context.Context, b nodeHealthBaseline, w nodeJournalWindow) (uint64, error) {
		return reader.checkWindow(step, b, w, nodeJournalWindow.verifyLegacy)
	}
	return b.reviewWindow(ctx, proof, plan, reader, check, func(step context.Context, inspect func(runningUpgradeUnits) error) (string, error) {
		return live.compareProcesses(step, p, helper.bootID, helper.process.executable, accept, func(now runningUpgradeUnits) error {
			if now.helper != helper.helper || now.forwarding != helper.forwarding || now.process != helper.process || now.nodeProcess.start <= helper.process.start {
				return ErrRecoveryRequired
			}
			return inspect(now)
		})
	})
}
