package hostruntime

import (
	"github.com/shapehost/shapebox/internal/guestexec"
	"strings"
	"testing"
	"time"
)

func retirementStateFixture() *execRetirementState {
	now := time.Unix(1800000000, 0).UTC()
	return &execRetirementState{Version: 1, Command: guestexec.RetirementCommand{Version: 1, RetirementID: strings.Repeat("a", 32), OwnerOperationID: strings.Repeat("b", 32), NodeID: "node", NodeGenerationSHA256: strings.Repeat("c", 64), Sequence: 1, RejectThroughUnix: now.Unix(), Entries: []guestexec.RetirementEntry{{ExecID: strings.Repeat("d", 32), CommandSHA256: strings.Repeat("e", 64), StartOperationID: strings.Repeat("f", 32), RequestWindowUnix: now.Unix(), ExpiresAt: now.Add(time.Minute), ResultSHA256: strings.Repeat("a", 64), Status: "completed"}}}}
}
func TestExecRetirementMonotonicTransitions(t *testing.T) {
	pending := retirementStateFixture()
	if !retirementTransition(nil, pending) {
		t.Fatal("initial")
	}
	foreign := *pending
	foreign.Command.RetirementID = strings.Repeat("e", 32)
	if retirementTransition(pending, &foreign) {
		t.Fatal("foreign replaces pending")
	}
	done := *pending
	h, _ := pending.Command.SHA256()
	done.Receipt = &guestexec.RetirementReceipt{RetiredCount: 1, Version: 1, RetirementID: pending.Command.RetirementID, CommandSHA256: h, OwnerOperationID: pending.Command.OwnerOperationID, Sequence: 1, RejectThroughUnix: pending.Command.RejectThroughUnix, CompletedAt: time.Now().UTC()}
	if !retirementTransition(pending, &done) {
		t.Fatal("completion")
	}
	if retirementTransition(&done, pending) {
		t.Fatal("completed back to pending")
	}
	next := foreign
	next.Command.Sequence = 2
	next.Command.RetiredBefore = 1
	if !retirementTransition(&done, &next) {
		t.Fatal("same-second next batch refused")
	}
	next.Command.RetiredBefore = 2
	if retirementTransition(&done, &next) {
		t.Fatal("skipped retired count")
	}
	next.Command.RetiredBefore = 1
	next.Command.RejectThroughUnix--
	if retirementTransition(&done, &next) {
		t.Fatal("floor regressed")
	}
	next.Command.RejectThroughUnix++
	next.Command.OwnerOperationID = strings.Repeat("e", 32)
	if retirementTransition(&done, &next) {
		t.Fatal("foreign owner")
	}
}
