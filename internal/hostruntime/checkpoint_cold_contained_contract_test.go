package hostruntime

import (
	"strings"
	"testing"
	"time"
)

func TestCheckpointColdContainedRecoveryBindings(t *testing.T) {
	cold, completed := coldRecoveryFixture()
	c := CheckpointColdContainedRecoveryCommand{Version: 1, OperationID: strings.Repeat("7", 32), Cold: cold, IssuedAt: cold.IssuedAt.Add(time.Second), TargetDataLossAcknowledged: true, TerminationAcknowledged: true}
	r := CheckpointColdContainedRecoveryResult{Version: 1, Command: c, FenceSHA256: c.FenceSHA256(), ColdCommandSHA256: cold.SHA256(), TargetProfileSHA256: strings.Repeat("9", 64), PreparedSHA256: strings.Repeat("8", 64), ContainmentSHA256: strings.Repeat("6", 64), HostBootID: cold.Abort.Command.Resume.Manifest.Compatibility.HostBootID, Helper: ProcessIdentity{2000000100, 1000}, Cgroup: ObjectIdentity{1, 2}, HelperExited: true, KillIssued: true, KillRequestedAt: c.IssuedAt, DrainedAt: c.IssuedAt.Add(time.Second), ResourcesRemoved: true, ArtifactsRemoved: true, CompletedAt: c.IssuedAt.Add(time.Second)}
	if !c.Valid() || !r.ValidFor(c) {
		t.Fatal("fixture")
	}
	for name, change := range map[string]func(*CheckpointColdContainedRecoveryCommand){
		"no termination acknowledgment": func(c *CheckpointColdContainedRecoveryCommand) { c.TerminationAcknowledged = false },
		"no acknowledgment":             func(c *CheckpointColdContainedRecoveryCommand) { c.TargetDataLossAcknowledged = false },
		"reuse cold operation":          func(c *CheckpointColdContainedRecoveryCommand) { c.OperationID = c.Cold.Identity.OperationID },
		"early":                         func(c *CheckpointColdContainedRecoveryCommand) { c.IssuedAt = c.Cold.IssuedAt.Add(-time.Second) },
	} {
		t.Run(name, func(t *testing.T) {
			bad := c
			change(&bad)
			if bad.Valid() || bad.SHA256() != "" {
				t.Fatal("unsafe command")
			}
		})
	}
	for name, change := range map[string]func(*CheckpointColdContainedRecoveryResult){
		"foreign command":    func(r *CheckpointColdContainedRecoveryResult) { r.Command.OperationID = strings.Repeat("5", 32) },
		"foreign fence":      func(r *CheckpointColdContainedRecoveryResult) { r.FenceSHA256 = strings.Repeat("5", 64) },
		"foreign cold":       func(r *CheckpointColdContainedRecoveryResult) { r.ColdCommandSHA256 = strings.Repeat("5", 64) },
		"unknown prepared":   func(r *CheckpointColdContainedRecoveryResult) { r.PreparedSHA256 = "" },
		"unknown launched":   func(r *CheckpointColdContainedRecoveryResult) { r.ContainmentSHA256 = "" },
		"unknown profile":    func(r *CheckpointColdContainedRecoveryResult) { r.TargetProfileSHA256 = "" },
		"old boot":           func(r *CheckpointColdContainedRecoveryResult) { r.HostBootID = "31234567-89ab-cdef-0123-456789abcdee" },
		"missing helper":     func(r *CheckpointColdContainedRecoveryResult) { r.Helper = ProcessIdentity{} },
		"missing cgroup":     func(r *CheckpointColdContainedRecoveryResult) { r.Cgroup = ObjectIdentity{} },
		"kill not issued":    func(r *CheckpointColdContainedRecoveryResult) { r.KillIssued = false },
		"early drain":        func(r *CheckpointColdContainedRecoveryResult) { r.DrainedAt = r.KillRequestedAt.Add(-time.Second) },
		"executor live":      func(r *CheckpointColdContainedRecoveryResult) { r.HelperExited = false },
		"resources retained": func(r *CheckpointColdContainedRecoveryResult) { r.ResourcesRemoved = false },
		"payload retained":   func(r *CheckpointColdContainedRecoveryResult) { r.ArtifactsRemoved = false },
		"early completion":   func(r *CheckpointColdContainedRecoveryResult) { r.CompletedAt = c.IssuedAt.Add(-time.Second) },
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
	q := CheckpointCleanupCommand{Version: 1, OperationID: strings.Repeat("4", 32), MachineID: s.MachineID, NodeID: s.NodeID, NodeGenerationSHA256: cold.Identity.NodeGenerationSHA256, StartOperationID: s.StartOperationID, StartCommandSHA256: s.StartCommandSHA256, DiskOwnerOperationID: s.DiskOwnerOperationID, ProfileSHA256: s.ProfileSHA256, Abort: &cold.Abort, ContainedRecovery: &r, Checkpoints: []CheckpointPin{{cold.Abort.Command.Resume.Manifest.CheckpointID, cold.Abort.Command.Resume.ManifestSHA256}}}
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
