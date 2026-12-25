package serviceinstall

import (
	"context"
	"os"
	"reflect"
)

// A failed source helper start is terminal for this writer. Retain the
// restored files and the staged release. Never infer a new generation
// or reconstruct authority from an interrupted rollback.
func (r *restoredSwap) recordFailure(ctx context.Context, stage *terminalStage, e upgradeCompletionEvidence, check func(context.Context) error, syncFile func(*os.File) error) error {
	if r == nil || r.consumed {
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
