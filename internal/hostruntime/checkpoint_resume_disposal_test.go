package hostruntime

import (
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
)

func disposalFixture(t *testing.T) (CheckpointResumeDisposalCommand, CheckpointResumeDisposalResult) {
	t.Helper()
	_, m, resume := checkpointCommandFixture()
	exit := checkpoint.ExitProof{Runtime: checkpointRuntimeFixture(m.Source.StartOperationID, m.Source.StartCommandSHA256, m.Compatibility.HostBootID), ReceiptSHA256: strings.Repeat("b", 64), ExitedAt: m.CreatedAt.Add(time.Second)}
	_, retirement := retirementFixture(resume, exit)
	retirement.Preparation.InventorySHA256 = retirement.QuarantineSHA256
	command := CheckpointResumeDisposalCommand{Version: 1, OperationID: strings.Repeat("7", 32), Retirement: retirement, IssuedAt: retirement.CompletedAt.Add(time.Second)}
	q := CheckpointResumeDisposalPreparationRequest{Version: 1, Command: command, IssuedAt: command.IssuedAt, ExpiresAt: command.IssuedAt.Add(time.Minute)}
	prep := CheckpointResumeDisposalPreparation{Version: 1, CommandSHA256: command.SHA256(), RequestSHA256: q.SHA256(), SessionID: strings.Repeat("8", 32), InventorySHA256: strings.Repeat("9", 64), PreparedAt: q.IssuedAt, ExpiresAt: q.ExpiresAt}
	result := CheckpointResumeDisposalResult{Version: 1, Command: command, Preparation: prep, QuarantineSHA256: retirement.QuarantineSHA256, ObjectsRemoved: true, ReleasedCopyDiskMiB: command.CopyBudgetMiB(), CompletedAt: prep.PreparedAt.Add(time.Second)}
	if !command.Valid() || !q.Valid() || !result.ValidFor(command) {
		t.Fatal("disposal fixture")
	}
	return command, result
}
func TestResumeDisposalExactRetirementAndTerminalProof(t *testing.T) {
	command, result := disposalFixture(t)
	for _, kind := range []string{"changed retirement", "wrong quarantine", "not removed", "wrong budget", "wrong session", "before preparation", "expired", "partial command"} {
		t.Run(kind, func(t *testing.T) {
			bad := result
			switch kind {
			case "changed retirement":
				bad.Command.Retirement.QuarantineSHA256 = strings.Repeat("f", 64)
			case "wrong quarantine":
				bad.QuarantineSHA256 = strings.Repeat("f", 64)
			case "not removed":
				bad.ObjectsRemoved = false
			case "wrong budget":
				bad.ReleasedCopyDiskMiB--
			case "wrong session":
				bad.Preparation.SessionID = ""
			case "before preparation":
				bad.CompletedAt = bad.Preparation.PreparedAt.Add(-time.Nanosecond)
			case "expired":
				bad.CompletedAt = bad.Preparation.ExpiresAt
			case "partial command":
				bad.Command.Retirement.Version = 0
			}
			if bad.ValidFor(command) {
				t.Fatal("invalid terminal proof accepted")
			}
		})
	}
	execution := CheckpointResumeDisposalExecution{Command: command, Preparation: result.Preparation}
	changed := execution
	changed.Preparation.InventorySHA256 = strings.Repeat("f", 64)
	if !execution.Valid() || execution.SHA256() == changed.SHA256() {
		t.Fatal("inventory not bound")
	}
	changed = execution
	changed.Preparation.ExistingResultSHA256 = result.SHA256()
	if !changed.Valid() || changed.SHA256() == execution.SHA256() {
		t.Fatal("existing result repair not bound")
	}
	for _, op := range []string{command.Retirement.Command.OperationID, command.Retirement.Command.Resume.Identity.OperationID, command.Retirement.Command.Resume.Manifest.Source.StartOperationID} {
		bad := command
		bad.OperationID = op
		if bad.Valid() {
			t.Fatal("reused operation")
		}
	}
	if !execution.AcceptsResult(result) || !changed.AcceptsResult(result) {
		t.Fatal("exact result rejected")
	}
	substituted := result
	substituted.Preparation.InventorySHA256 = strings.Repeat("f", 64)
	if execution.AcceptsResult(substituted) || changed.AcceptsResult(substituted) {
		t.Fatal("receipt substitution accepted")
	}
	ref := result.StoreDisposal()
	if ref.OperationID != command.OperationID || ref.RetirementSHA256 != command.Retirement.StoreRetirement().SHA256() || ref.ReceiptSHA256 != result.SHA256() {
		t.Fatal("store disposal reference mismatch")
	}

}
