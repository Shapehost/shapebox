package hostruntime

import (
	"strings"
	"testing"
	"time"
)

func TestCheckpointColdLaunchRecoveryBindings(t *testing.T) {
	cold, completed := coldRecoveryFixture()
	c := CheckpointColdLaunchRecoveryCommand{Version: 1, OperationID: strings.Repeat("7", 32), Cold: cold, IssuedAt: cold.IssuedAt.Add(time.Second), TargetDataLossAcknowledged: true}
	r := CheckpointColdLaunchRecoveryResult{Version: 1, Command: c, FenceSHA256: c.FenceSHA256(), ColdCommandSHA256: cold.SHA256(), TargetProfileSHA256: strings.Repeat("9", 64), PreparedSHA256: strings.Repeat("8", 64), LaunchedSHA256: strings.Repeat("6", 64), HostBootID: cold.Abort.Command.Resume.Manifest.Compatibility.HostBootID, Helper: ProcessIdentity{2000000100, 1000}, Process: ProcessIdentity{2000000101, 1001}, ExecutorsExited: true, ResourcesRemoved: true, ArtifactsRemoved: true, CompletedAt: c.IssuedAt.Add(time.Second)}
	if !c.Valid() || !r.ValidFor(c) {
		t.Fatal("fixture")
	}
	for name, change := range map[string]func(*CheckpointColdLaunchRecoveryCommand){
		"no acknowledgment":    func(c *CheckpointColdLaunchRecoveryCommand) { c.TargetDataLossAcknowledged = false },
		"reuse cold operation": func(c *CheckpointColdLaunchRecoveryCommand) { c.OperationID = c.Cold.Identity.OperationID },
		"early":                func(c *CheckpointColdLaunchRecoveryCommand) { c.IssuedAt = c.Cold.IssuedAt.Add(-time.Second) },
	} {
		t.Run(name, func(t *testing.T) {
			bad := c
			change(&bad)
			if bad.Valid() || bad.SHA256() != "" {
				t.Fatal("unsafe command")
			}
		})
	}
	for name, change := range map[string]func(*CheckpointColdLaunchRecoveryResult){
		"foreign command":    func(r *CheckpointColdLaunchRecoveryResult) { r.Command.OperationID = strings.Repeat("5", 32) },
		"foreign fence":      func(r *CheckpointColdLaunchRecoveryResult) { r.FenceSHA256 = strings.Repeat("5", 64) },
		"foreign cold":       func(r *CheckpointColdLaunchRecoveryResult) { r.ColdCommandSHA256 = strings.Repeat("5", 64) },
		"unknown prepared":   func(r *CheckpointColdLaunchRecoveryResult) { r.PreparedSHA256 = "" },
		"unknown launched":   func(r *CheckpointColdLaunchRecoveryResult) { r.LaunchedSHA256 = "" },
		"unknown profile":    func(r *CheckpointColdLaunchRecoveryResult) { r.TargetProfileSHA256 = "" },
		"old boot":           func(r *CheckpointColdLaunchRecoveryResult) { r.HostBootID = "31234567-89ab-cdef-0123-456789abcdee" },
		"missing helper":     func(r *CheckpointColdLaunchRecoveryResult) { r.Helper = ProcessIdentity{} },
		"missing process":    func(r *CheckpointColdLaunchRecoveryResult) { r.Process = ProcessIdentity{} },
		"same pid":           func(r *CheckpointColdLaunchRecoveryResult) { r.Process.PID = r.Helper.PID },
		"executor live":      func(r *CheckpointColdLaunchRecoveryResult) { r.ExecutorsExited = false },
		"resources retained": func(r *CheckpointColdLaunchRecoveryResult) { r.ResourcesRemoved = false },
		"payload retained":   func(r *CheckpointColdLaunchRecoveryResult) { r.ArtifactsRemoved = false },
		"early completion":   func(r *CheckpointColdLaunchRecoveryResult) { r.CompletedAt = c.IssuedAt.Add(-time.Second) },
	} {
		t.Run(name, func(t *testing.T) {
			bad := r
			change(&bad)
			if bad.ValidFor(c) {
				t.Fatal("unsafe recovery receipt")
			}
		})
	}
	s := cold.Abort.Command.Resume.Manifest.Source
	q := CheckpointCleanupCommand{Version: 1, OperationID: strings.Repeat("4", 32), MachineID: s.MachineID, NodeID: s.NodeID, NodeGenerationSHA256: cold.Identity.NodeGenerationSHA256, StartOperationID: s.StartOperationID, StartCommandSHA256: s.StartCommandSHA256, DiskOwnerOperationID: s.DiskOwnerOperationID, ProfileSHA256: s.ProfileSHA256, Abort: &cold.Abort, LaunchRecovery: &r, Checkpoints: []CheckpointPin{{cold.Abort.Command.Resume.Manifest.CheckpointID, cold.Abort.Command.Resume.ManifestSHA256}}}
	if !q.Valid() {
		t.Fatal("source cleanup")
	}
	q.Cold = &completed
	if q.Valid() {
		t.Fatal("completed and recovered mixed")
	}
	q.Cold = nil
	q.Disposal = &CheckpointColdDisposalResult{}
	if q.Valid() {
		t.Fatal("no-launch and launched mixed")
	}
	q.Disposal = nil
	q.StartOperationID = cold.Identity.OperationID
	if q.Valid() {
		t.Fatal("invented target delete")
	}
}
