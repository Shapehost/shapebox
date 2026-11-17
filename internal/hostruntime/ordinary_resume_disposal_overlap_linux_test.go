//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestOrdinaryDisposalStillValidSessionSerializesRepair(t *testing.T) {
	f, c := ordinaryDisposalDiskFixture(t)
	old := prepareOrdinaryDisposalDisk(t, f, c)
	repair := OrdinaryResumeDisposalRepair{Generation: 1, OperationID: strings.Repeat("91", 16), PriorExecutionSHA256: old.SHA256()}
	now := time.Now().UTC()
	request := OrdinaryResumeDisposalPreparationRequest{Version: 1, Command: c, Repair: repair, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	if !old.Preparation.ExpiresAt.After(now) {
		t.Fatal("old preparation already expired")
	}
	if _, err := f.PrepareOrdinaryResumeDisposal(context.Background(), request); !errors.Is(err, ErrBusy) {
		t.Fatal("overlapping repair did not respect retained old session", err)
	}
	// Old authority can still win exclusive execution. Interrupt only after its
	// durable intent, then repair that exact intent without waiting for expiry.
	if _, err := f.executeOrdinaryResumeDisposal(context.Background(), old, func(point string) error {
		if point == "intent_published" {
			return ErrRecoveryRequired
		}
		return nil
	}); !errors.Is(err, ErrRecoveryRequired) {
		t.Fatal("old execution interruption", err)
	}
	if !old.Preparation.ExpiresAt.After(time.Now().UTC()) {
		t.Fatal("test accidentally drained old authority")
	}
	fresh := prepareOrdinaryDisposalDisk(t, f, c, repair)
	// The closed original session cannot execute even while the repair is only
	// prepared and both preparation intervals remain valid.
	if _, err := f.ExecuteOrdinaryResumeDisposal(context.Background(), old); err == nil {
		t.Fatal("closed old session executed beside newer preparation")
	}
	result, err := f.ExecuteOrdinaryResumeDisposal(context.Background(), fresh)
	if err != nil || !fresh.AcceptsResult(result) {
		t.Fatal("explicit repair", err)
	}
	if _, err := f.ExecuteOrdinaryResumeDisposal(context.Background(), old); err == nil {
		t.Fatal("late old execution replaced repaired result")
	}
	replay, found, err := f.LookupOrdinaryResumeDisposal(context.Background(), c)
	if err != nil || !found || replay.SHA256() != result.SHA256() {
		t.Fatal("late old delivery changed exact receipt", err)
	}
}
