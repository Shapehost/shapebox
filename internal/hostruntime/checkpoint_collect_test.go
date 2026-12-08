package hostruntime

import (
	"github.com/shapehost/shapebox/internal/checkpoint"
	"strings"
	"testing"
	"time"
)

func checkpointCollectFixture() (CheckpointCollectCommand, CheckpointCollectResult) {
	s, m, rc := checkpointCommandFixture()
	rc.ProfileSHA256 = s.Source.ProfileSHA256
	target := SuspendResult{Version: 1, Command: s, Manifest: m, SourceExit: checkpoint.ExitProof{Runtime: checkpointRuntimeFixture(s.Source.StartOperationID, s.Source.StartCommandSHA256, s.Compatibility.HostBootID), ReceiptSHA256: strings.Repeat("1", 64), ExitedAt: m.CreatedAt.Add(time.Second)}, CompletedAt: rc.IssuedAt}
	status := observationFixture()
	status.RuntimeProfile = &m.Resources
	status.RuntimeProfileSHA256 = m.Resources.SHA256()
	status.OperationID = rc.Identity.OperationID
	status.CommandSHA256 = rc.SHA256()
	status.ProfileSHA256 = rc.ProfileSHA256
	status.StartedAt = rc.IssuedAt.Add(time.Second)
	resumed := ResumeResult{Version: 1, Command: rc, Status: status, Runtime: checkpointRuntimeFixture(rc.Identity.OperationID, rc.SHA256(), rc.CurrentCompatibility.HostBootID), CompletedAt: status.StartedAt.Add(time.Second)}
	next := s
	next.CheckpointID = strings.Repeat("2", 32)
	next.Source.StartOperationID = rc.Identity.OperationID
	next.Source.StartCommandSHA256 = rc.SHA256()
	next.Source.Generation = rc.Identity.MachineGeneration
	next.Source.AssignmentID = rc.Identity.AssignmentID
	next.Source.AssignmentEpoch = rc.Identity.AssignmentEpoch
	next.Source.SuspendOperationID = strings.Repeat("3", 32)
	next.IssuedAt = resumed.CompletedAt.Add(time.Second)
	nm := m
	nm.CheckpointID = next.CheckpointID
	nm.Source = next.ManifestSource()
	nm.CreatedAt = next.IssuedAt.Add(time.Second)
	successor := SuspendResult{Version: 1, Command: next, Manifest: nm, SourceExit: checkpoint.ExitProof{Runtime: resumed.Runtime, ReceiptSHA256: strings.Repeat("4", 64), ExitedAt: nm.CreatedAt.Add(time.Second)}, CompletedAt: nm.CreatedAt.Add(2 * time.Second)}
	c := CheckpointCollectCommand{Version: 1, OperationID: strings.Repeat("5", 32), NodeGenerationSHA256: s.Source.NodeGenerationSHA256, MachineID: s.Source.MachineID, NodeID: s.Source.NodeID, DiskOwnerOperationID: s.Source.DiskOwnerOperationID, ProfileSHA256: s.Source.ProfileSHA256, Target: target, Resume: resumed, Successor: successor}
	identity := rc.ResumeIdentity()
	runtime := resumed.Runtime
	source := target.SourceExit
	exit := successor.SourceExit
	collection := checkpoint.CollectionReceipt{Version: 1, Manifest: m, Ownership: checkpoint.Ownership{Version: 1, CheckpointID: m.CheckpointID, ManifestSHA256: m.SHA256(), Revision: 5, Phase: "retired", SourceExit: &source, Resume: &identity, Runtime: &runtime, ResumeExit: &exit}, CollectedAt: successor.CompletedAt.Add(time.Second)}
	return c, CheckpointCollectResult{Version: 1, Command: c, Collection: collection, CompletedAt: collection.CollectedAt.Add(time.Second), ArtifactsRemoved: true, BackingRemoved: true}
}
func TestCheckpointCollectRequiresExactConsumedLineage(t *testing.T) {
	c, r := checkpointCollectFixture()
	if !c.Valid() || !r.ValidFor(c) {
		t.Fatalf("invalid fixture target=%v resume=%v successor=%v collection=%v command=%v result=%v", c.Target.ValidFor(c.Target.Command), c.Resume.ValidFor(c.Resume.Command), c.Successor.ValidFor(c.Successor.Command), r.Collection.Valid(), c.Valid(), r.ValidFor(c))
	}
	for name, mutate := range map[string]func(*CheckpointCollectCommand){
		"foreign project": func(c *CheckpointCollectCommand) {
			c.Successor.Command.Source.ProjectID = "other"
			c.Successor.Manifest.Source = c.Successor.Command.ManifestSource()
		},
		"changed artifact": func(c *CheckpointCollectCommand) {
			c.Successor.Command.Source.KernelSHA256 = strings.Repeat("9", 64)
			c.Successor.Manifest.Source = c.Successor.Command.ManifestSource()
		},
		"current checkpoint": func(c *CheckpointCollectCommand) { c.Target = c.Successor },
		"foreign consumer":   func(c *CheckpointCollectCommand) { c.Successor.SourceExit.Runtime.PID++ },
		"other owner":        func(c *CheckpointCollectCommand) { c.DiskOwnerOperationID = strings.Repeat("9", 32) },
		"other generation":   func(c *CheckpointCollectCommand) { c.NodeGenerationSHA256 = strings.Repeat("9", 64) },
		"reused operation":   func(c *CheckpointCollectCommand) { c.OperationID = c.Resume.Command.Identity.OperationID },
	} {
		t.Run(name, func(t *testing.T) {
			b := c
			mutate(&b)
			if b.Valid() || b.SHA256() != "" || r.ValidFor(b) {
				t.Fatal("unbound collection accepted")
			}
		})
	}
	for name, mutate := range map[string]func(*CheckpointCollectResult){
		"missing payload deletion": func(r *CheckpointCollectResult) { r.ArtifactsRemoved = false },
		"missing backing deletion": func(r *CheckpointCollectResult) { r.BackingRemoved = false },
		"early collection":         func(r *CheckpointCollectResult) { r.Collection.CollectedAt = c.Resume.CompletedAt },
		"wrong target":             func(r *CheckpointCollectResult) { r.Collection.Manifest = c.Successor.Manifest },
		"early completion":         func(r *CheckpointCollectResult) { r.CompletedAt = r.Collection.CollectedAt.Add(-time.Second) },
	} {
		t.Run(name, func(t *testing.T) {
			b := r
			mutate(&b)
			if b.ValidFor(c) {
				t.Fatal("incomplete collection accepted")
			}
		})
	}
}
