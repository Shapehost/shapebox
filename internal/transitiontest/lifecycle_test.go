package transitiontest

import (
	"strings"
	"testing"
)

// TestLifecycleBuildersValid runs every lifecycle and export builder: each
// panics unless its value passes the validity check against its command
// (SEC-63). RestoreAbort needs a stored snapshot manifest and is exercised
// by the cross-node matrix.
func TestLifecycleBuildersValid(t *testing.T) {
	r := OrdinaryResume()
	r.MachineCommandSHA256 = strings.Repeat("9", 64) // bound, as the CP issues it
	Suspend()
	Discovery()
	Launched(r)
	RecoveryObservation(r)
	CheckpointCollect()
	CheckpointCleanup()
	Cold(r)
	ColdDisposal(r)
	ColdLaunchRecovery(r)
	ColdContainedRecovery(r)
	c := Export(strings.Repeat("e6", 16), "node-a")
	ExportReleased(c, "verified")
	ExportReleased(c, "canceled")
	seen := map[string]bool{}
	for _, id := range []string{DiscoveryChallengeID, RecoveryChallengeID, SuccessorCheckpointID, SuccessorSuspendOperationID, CheckpointCollectOperationID, CheckpointCleanupOperationID, ColdOperationID, ColdAssignmentID, ColdDisposalOperationID, ColdLaunchRecoveryID, ColdContainedRecoveryID, ExportOperationID, r.Manifest.CheckpointID, r.Identity.OperationID} {
		if seen[id] {
			t.Fatalf("identifier %s is used twice", id)
		}
		seen[id] = true
	}
}
