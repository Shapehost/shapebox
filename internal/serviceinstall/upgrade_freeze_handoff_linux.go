package serviceinstall

import (
	"context"
	"maps"
	"os"
	"path/filepath"
	"slices"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// The freeze snapshot also pins the agent and staging directories. The
// record writer compares just the journal, so keep those two directory
// checks separately through both syncs without changing the captured map.
func commitHelperQuiescent(ctx context.Context, prefix *freezePrefix, stage *terminalStage, proof upgradeHistoricalProof, plan upgradeJournalPlan, stable func(context.Context) error, syncFile func(*os.File) error) (*upgradeJournalSnapshot, error) {
	if prefix == nil || prefix.journal == nil || stage == nil || stage.data != prefix.data || stable == nil || syncFile == nil || upgradeReviewExpired(ctx) || prefix.verify(stage.data) != nil {
		return nil, ErrRecoveryRequired
	}
	records := *prefix.journal
	records.stamps = maps.Clone(records.stamps)
	dirs := [2]string{"service-agent", terminalStageName}
	for _, name := range dirs {
		delete(records.stamps, filepath.Join(stage.data.Name(), name))
	}
	check := func(step context.Context) error {
		if stable(step) != nil || !stage.intact() {
			return ErrRecoveryRequired
		}
		pins := upgradeJournalSnapshot{stamps: make(map[string]upgradeJournalStamp)}
		for _, name := range dirs {
			f, err := pins.open(stage.data, name, true)
			if err != nil || f.Close() != nil || pins.stamps[f.Name()] != prefix.journal.stamps[f.Name()] {
				return ErrRecoveryRequired
			}
		}
		return nil
	}
	return recordHelperQuiescent(ctx, stage, &records, proof, plan, check, syncFile)
}

// The publisher fills the observed intent time and backup descriptor
// before returning. The terminal result is available only on success.
type freezeHandoff struct {
	stageDir, opt, source *os.File
	input                 upgradeCompletionInput
	target                upgradeJournalStamp
	nodeConfig, nodeCA    []byte
	certificate           [32]byte
	prepare               prepareUpgradeHeartbeat
	terminal              upgradegrant.Terminal
}

func (h *freezeHandoff) published(e upgradePlanEvidence, stage *terminalStage) (upgradeCompletionInput, upgradeHistoricalProof, error) {
	var zero upgradeCompletionInput
	if len(h.input.prior) != 1 {
		return zero, upgradeHistoricalProof{}, ErrRecoveryRequired
	}
	in := h.input
	in.stage = stage
	in.prior = slices.Clone(in.prior)
	proof := upgradeHistoricalProof{e, in.prior[0]}
	if !in.validObservations(proof) {
		return zero, upgradeHistoricalProof{}, ErrRecoveryRequired
	}
	return in, proof, nil
}
