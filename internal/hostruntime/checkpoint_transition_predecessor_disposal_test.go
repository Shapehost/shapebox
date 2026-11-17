package hostruntime

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func transitionPredecessorDisposalFixture(t *testing.T) (TransitionPredecessorDisposalCommand, TransitionPredecessorDisposalResult) {
	t.Helper()
	transition, retirement := transitionExecutionAndRetirementFixture(t)
	c := TransitionPredecessorDisposalCommand{Version: 1, OperationID: strings.Repeat("4", 32), Transition: transition, Retirement: retirement, IssuedAt: transition.IssuedAt.Add(time.Second)}
	q := TransitionPredecessorDisposalPreparationRequest{Version: 1, Command: c, IssuedAt: c.IssuedAt, ExpiresAt: c.IssuedAt.Add(time.Minute)}
	p := TransitionPredecessorDisposalPreparation{Version: 1, CommandSHA256: c.SHA256(), RequestSHA256: q.SHA256(), SessionID: strings.Repeat("2", 32), InventorySHA256: strings.Repeat("3", 64), PreparedAt: q.IssuedAt, ExpiresAt: q.ExpiresAt}
	r := TransitionPredecessorDisposalResult{Version: 1, Command: c, Preparation: p, QuarantineSHA256: retirement.QuarantineSHA256, ObjectsRemoved: true, ReleasedCopyDiskMiB: c.CopyBudgetMiB(), CompletedAt: c.IssuedAt.Add(time.Second)}
	if !c.Valid() || !q.Valid() || !r.ValidFor(c) {
		t.Fatal("predecessor disposal fixture")
	}
	return c, r
}
func TestTransitionPredecessorDisposalPreservesHistoricalIdentity(t *testing.T) {
	c, r := transitionPredecessorDisposalFixture(t)
	before, _ := json.Marshal(c.Retirement)
	if c.Transition.Identity.NodeGenerationSHA256 == c.Retirement.Command.Resume.Identity.NodeGenerationSHA256 {
		t.Fatal("fixture lacks actual generation transition")
	}
	ref := r.StoreDisposal()
	if !ref.Valid() || ref.RetirementSHA256 != c.Retirement.StoreRetirement().SHA256() || ref.ReceiptSHA256 != r.SHA256() {
		t.Fatal("physical receipt does not preserve old retirement")
	}
	after, _ := json.Marshal(r.Command.Retirement)
	if string(before) != string(after) {
		t.Fatal("historical retirement rewritten")
	}
	e := TransitionPredecessorDisposalExecution{Command: c, Preparation: r.Preparation}
	if !e.Valid() || !e.AcceptsResult(r) {
		t.Fatal("execution binding")
	}
	raw, _ := json.Marshal(c)
	t.Logf("canonical command bytes: %d", len(raw))
	for name, mutate := range map[string]func(*TransitionPredecessorDisposalCommand){
		"old-retirement-alias": func(v *TransitionPredecessorDisposalCommand) { v.OperationID = v.Retirement.Command.OperationID },
		"old-resume-alias": func(v *TransitionPredecessorDisposalCommand) {
			v.OperationID = v.Retirement.Command.Resume.Identity.OperationID
		},
		"target-resume-alias": func(v *TransitionPredecessorDisposalCommand) { v.OperationID = v.Transition.Identity.OperationID },
		"changed-retirement":  func(v *TransitionPredecessorDisposalCommand) { v.Retirement.QuarantineSHA256 = strings.Repeat("f", 64) },
		"source-as-target": func(v *TransitionPredecessorDisposalCommand) {
			v.Transition.Identity.NodeGenerationSHA256 = v.Retirement.Command.Resume.Identity.NodeGenerationSHA256
		},
		"before-transition": func(v *TransitionPredecessorDisposalCommand) {
			v.IssuedAt = v.Transition.IssuedAt.Add(-time.Microsecond)
		},
	} {
		t.Run(name, func(t *testing.T) {
			copy := c
			mutate(&copy)
			if copy.Valid() {
				t.Fatal("substituted authority accepted")
			}
		})
	}
	bad := r
	bad.ObjectsRemoved = false
	if bad.ValidFor(c) {
		t.Fatal("no physical removal proof accepted")
	}
	bad = r
	bad.ReleasedCopyDiskMiB++
	if bad.ValidFor(c) {
		t.Fatal("wrong allocation released")
	}
	bad = r
	bad.Preparation.SessionID = strings.Repeat("4", 32)
	if e.AcceptsResult(bad) {
		t.Fatal("different execution session accepted")
	}
}

func TestTransitionPredecessorDisposalBindsInterruptedLegacyIntent(t *testing.T) {
	c, _ := transitionPredecessorDisposalFixture(t)
	previous := CheckpointResumeDisposalCommand{Version: 1, OperationID: strings.Repeat("2", 32), Retirement: c.Retirement, IssuedAt: c.Retirement.CompletedAt.Add(time.Microsecond)}
	c.PreviousDisposal = &previous
	if !c.Valid() {
		t.Fatal("exact interrupted legacy intent refused")
	}
	old := snapshotHash(previous)
	if snapshotHash(*c.PreviousDisposal) != old {
		t.Fatal("legacy command normalized")
	}
	for _, change := range []func(*CheckpointResumeDisposalCommand){func(v *CheckpointResumeDisposalCommand) { v.OperationID = c.OperationID }, func(v *CheckpointResumeDisposalCommand) { v.OperationID = c.Transition.Identity.OperationID }, func(v *CheckpointResumeDisposalCommand) { v.IssuedAt = c.IssuedAt.Add(time.Microsecond) }, func(v *CheckpointResumeDisposalCommand) { v.Retirement.QuarantineSHA256 = strings.Repeat("e", 64) }} {
		copy := previous
		change(&copy)
		c.PreviousDisposal = &copy
		if c.Valid() {
			t.Fatal("substituted old disposal accepted")
		}
	}
}
