package transitiontest

import (
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// TestLifecycleBuildersValid runs every lifecycle, export and restore-abort
// builder: each panics unless its value passes the validity check against
// its command (SEC-63). RestoreAbort runs against a synthetic ready snapshot
// manifest here; the cross-node matrix runs it against the stored one.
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
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	sc := hostruntime.SnapshotCommand{Version: 1, Action: "create", OperationID: strings.Repeat("f0", 16), SnapshotID: strings.Repeat("f1", 16), ProjectID: "project", SourceMachineID: strings.Repeat("f2", 16), SourceGeneration: 1, SourceAssignmentID: strings.Repeat("f3", 16), SourceAssignmentEpoch: 1, SourceStartOperationID: strings.Repeat("f4", 16), SourceStartCommandSHA256: strings.Repeat("1", 64), DiskOwnerOperationID: strings.Repeat("f4", 16), SourceNodeID: "node-a", SourceNodeGenerationSHA256: strings.Repeat("2", 64), StopOperationID: strings.Repeat("f5", 16), ShutdownEvidenceSHA256: strings.Repeat("3", 64), QualifiedProfileSHA256: strings.Repeat("4", 64), ArtifactPolicyID: "policy", KernelSHA256: strings.Repeat("5", 64), RootFSSHA256: strings.Repeat("6", 64), DataDiskSHA256: strings.Repeat("7", 64), IssuedAt: at}
	m := hostruntime.SnapshotManifest{Version: 1, Command: sc, Consistency: "offline", Durability: "local_ready", Root: hostruntime.SnapshotDisk{Bytes: 4, SHA256: strings.Repeat("8", 64)}, Data: hostruntime.SnapshotDisk{Bytes: 4, SHA256: strings.Repeat("9", 64)}, CreatedAt: at.Add(time.Second)}
	if !m.Valid() {
		t.Fatal("invalid synthetic snapshot manifest")
	}
	a, receipt := RestoreAbort(m, strings.Repeat("f6", 16), strings.Repeat("f7", 16), strings.Repeat("a", 64), at)
	if a.Spec.Restore.OperationID != strings.Repeat("f7", 16) || a.Spec.Restore.CommandSHA256 != strings.Repeat("a", 64) || a.Spec.Restore.Identity.MachineID != strings.Repeat("f6", 16) || receipt.Abort.SHA256() != a.SHA256() {
		t.Fatal("restore abort does not name the given restore", a.Spec.Restore)
	}
	seen := map[string]bool{}
	for _, id := range []string{DiscoveryChallengeID, RecoveryChallengeID, SuccessorCheckpointID, SuccessorSuspendOperationID, CheckpointCollectOperationID, CheckpointCleanupOperationID, ColdOperationID, ColdAssignmentID, ColdDisposalOperationID, ColdLaunchRecoveryID, ColdContainedRecoveryID, ExportOperationID, r.Manifest.CheckpointID, r.Identity.OperationID} {
		if seen[id] {
			t.Fatalf("identifier %s is used twice", id)
		}
		seen[id] = true
	}
}
