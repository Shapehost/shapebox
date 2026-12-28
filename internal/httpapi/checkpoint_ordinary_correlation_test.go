package httpapi

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/telemetry"
)

func TestOrdinaryCheckpointAdmissionCorrelation(t *testing.T) {
	// Each stored command retains the earlier commands in the chain. For
	// both admission and replay, correlate the operation returned by the
	// store, never the ID of an earlier operation or the prior repair.
	var recovery machines.OrdinaryResumeRecoveryOperation
	recovery.Command.OperationID = strings.Repeat("1", 32)
	recovery.Command.Resume.Identity.OperationID = strings.Repeat("a", 32)
	source := &recovery.Command.Resume.Manifest.Source
	source.MachineID, source.NodeID = "machine", "node"
	var disposal machines.OrdinaryResumeDisposalOperation
	disposal.Command.OperationID = strings.Repeat("2", 32)
	disposal.Command.Recovery.Command = recovery.Command
	var cleanup machines.OrdinaryResumeCleanupOperation
	cleanup.Command.OperationID = strings.Repeat("3", 32)
	cleanup.Command.Disposal.Command = disposal.Command
	var recoveryRepair machines.OrdinaryResumeRecoveryRepairOperation
	recoveryRepair.Command.Command = recovery.Command
	recoveryRepair.Command.RepairID = strings.Repeat("4", 32)
	recoveryRepair.Command.PriorRepairID = strings.Repeat("b", 32)
	var disposalRepair machines.OrdinaryDisposalRepairOperation
	disposalRepair.Command = disposal.Command
	disposalRepair.Repair.OperationID = strings.Repeat("5", 32)
	var cleanupRepair machines.OrdinaryCleanupRepairOperation
	cleanupRepair.Command = cleanup.Command
	cleanupRepair.Repair.OperationID = strings.Repeat("6", 32)

	for _, tc := range []struct {
		action, op string
		annotate   func(*http.Request)
	}{
		{"ordinary-resume-recovery", recovery.Command.OperationID, func(r *http.Request) { annotateOrdinaryRecovery(r, &recovery) }},
		{"ordinary-resume-dispose", disposal.Command.OperationID, func(r *http.Request) { annotateOrdinaryDisposal(r, &disposal) }},
		{"ordinary-resume-cleanup", cleanup.Command.OperationID, func(r *http.Request) { annotateOrdinaryCleanup(r, &cleanup) }},
		{"ordinary-resume-recovery-repair", recoveryRepair.Command.RepairID, func(r *http.Request) { annotateOrdinaryRecoveryRepair(r, &recoveryRepair) }},
		{"ordinary-disposal-repair", disposalRepair.Repair.OperationID, func(r *http.Request) { annotateOrdinaryDisposalRepair(r, &disposalRepair) }},
		{"ordinary-cleanup-repair", cleanupRepair.Repair.OperationID, func(r *http.Request) { annotateOrdinaryCleanupRepair(r, &cleanupRepair) }},
	} {
		t.Run(tc.action, func(t *testing.T) {
			ctx, req := telemetry.NewRequest(t.Context())
			tc.annotate(httptest.NewRequestWithContext(ctx, http.MethodPost, "/", nil))
			got, action := req.Snapshot()
			want := telemetry.Correlation{Operation: tc.op, Machine: "machine", Node: "node"}
			if got != want || action != "machine.checkpoint."+tc.action {
				t.Fatalf("got %v action %q, want %v action machine.checkpoint.%s", got, action, want, tc.action)
			}
		})
	}
}
