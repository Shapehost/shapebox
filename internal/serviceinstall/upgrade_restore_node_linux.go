package serviceinstall

import (
	"context"
	"reflect"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// Compare only after independently establishing an acknowledgement-free
// source. A missing acknowledgement cannot select this review or permit a
// restart. The caller retains the installer locks and the stage 1 evidence.
func (b nodeHealthBaseline) reviewLegacy(ctx context.Context, source legacyNodeSource, pins upgradeHistoryPins, initial upgradeInitialInstall, proof upgradeHistoricalProof, plan upgradeJournalPlan, helper stoppedUpgradeUnits, generation string, reader nodeHealthReader, live runningReportReview, capture *rollbackWitnessEvidence) (string, error) {
	p := proof.Installed
	if !source.matches(pins, initial, proof, plan) ||
		!b.matchesRestoredHelper(proof, helper, generation) {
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
		return reader.checkWindow(step, b, w, func(checked nodeJournalWindow, raw []byte) error {
			if err := checked.verifyLegacy(raw); err != nil {
				return err
			}
			// Keep the bytes actually verified and the final clock sample. Only
			// the active writer can use them after the remaining checks succeed.
			if capture != nil {
				capture.window = checked
				capture.journal = string(raw)
			}
			return nil
		})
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

func (b nodeHealthBaseline) matchesRestoredHelper(proof upgradeHistoricalProof, helper stoppedUpgradeUnits, generation string) bool {
	p := proof.Installed
	return helper.helper.validInvocation() && validHash(generation) && generation != proof.Generation.SHA256() &&
		helper.bootID == proof.Generation.BootID && helper.process.pinned() && helper.process.digest == p.Agent.SHA256 &&
		helper.process.digest == proof.Generation.HelperSHA256 && helper.validServices(p, helper.process.pid) &&
		helper.sameStoppedStart(helper, proof.Host.MemoryTotalBytes) && helper.helper.changed <= b.from && helper.node.changed <= b.from && helper.forwarding.changed <= b.from
}
