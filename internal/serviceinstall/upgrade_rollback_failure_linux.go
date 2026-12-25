package serviceinstall

import (
	"context"
	"os"
	"reflect"
	"slices"
	"time"
)

// A failed manager command or helper start is terminal for this writer.
func (r *restoredSwap) recordSourceFailure(ctx context.Context, in upgradeCompletionInput, proof upgradeHistoricalProof, check func(context.Context) error) error {
	e := upgradeCompletionEvidence{proof: proof, pins: in.pins, initial: in.initial, target: in.target, forms: r.forms, times: append(slices.Clone(in.prior), r.intentAt), observed: time.Now().UTC()}
	return r.recordFailure(ctx, in.stage, e, check, (*os.File).Sync)
}

// Consume the writer on the first attempt. Retain the
// restored files and the staged release. Never infer a new generation
// or reconstruct authority from an interrupted rollback.
func (r *restoredSwap) recordFailure(ctx context.Context, stage *terminalStage, e upgradeCompletionEvidence, check func(context.Context) error, syncFile func(*os.File) error) error {
	if r == nil || r.consumed || r.verified != nil {
		return ErrRecoveryRequired
	}
	r.consumed = true
	if upgradeReviewExpired(ctx) || stage == nil || !stage.intact() || r.journal == nil || len(r.journal.attempts) == 0 || check == nil || syncFile == nil ||
		len(e.times) == 0 || !r.intentAt.Equal(e.times[len(e.times)-1]) || !reflect.DeepEqual(r.forms, e.forms) {
		return ErrRecoveryRequired
	}
	expected, err := scanUpgradeRecords(stage.data)
	if err != nil || !reflect.DeepEqual(expected, r.journal) {
		return ErrRecoveryRequired
	}
	name := expected.attempts[len(expected.attempts)-1]
	raw, err := e.failureReceipt(expected.records[name], true)
	if err != nil {
		return ErrRecoveryRequired
	}
	_, _, err = appendClosedRecord(ctx, stage, expected, name, "receipt.json", raw, false, nil, check, syncFile)
	return err
}
