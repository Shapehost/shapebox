package hostruntime

import (
	"github.com/shapehost/shapebox/internal/checkpoint"
	"strings"
	"testing"
	"time"
)

func TestResumeRetirementExecutionBindsFreshOrExactHistoricalReceipt(t *testing.T) {
	_, manifest, resume := checkpointCommandFixture()
	exit := checkpoint.ExitProof{Runtime: checkpointRuntimeFixture(manifest.Source.StartOperationID, manifest.Source.StartCommandSHA256, manifest.Compatibility.HostBootID), ReceiptSHA256: strings.Repeat("b", 64), ExitedAt: manifest.CreatedAt.Add(time.Second)}
	c, result := retirementFixture(resume, exit)
	execution := CheckpointResumeRetirementExecution{Command: c, Preparation: result.Preparation}
	if !execution.AcceptsResult(result) {
		t.Fatal("fresh receipt rejected")
	}
	execution.Preparation.SessionID = strings.Repeat("f", 32)
	if execution.AcceptsResult(result) {
		t.Fatal("foreign inventory session accepted")
	}
	execution.Preparation.ExistingResultSHA256 = result.SHA256()
	if !execution.AcceptsResult(result) {
		t.Fatal("exact historical receipt rejected")
	}
	changed := result
	changed.QuarantineSHA256 = strings.Repeat("a", 64)
	if execution.AcceptsResult(changed) {
		t.Fatal("changed historical receipt accepted")
	}
	execution.Preparation.ExistingResultSHA256 = strings.Repeat("a", 64)
	if execution.AcceptsResult(result) {
		t.Fatal("wrong published receipt hash accepted")
	}
}
