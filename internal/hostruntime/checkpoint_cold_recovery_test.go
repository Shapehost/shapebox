package hostruntime

import (
	"github.com/shapehost/shapebox/internal/checkpoint"
	"strings"
	"testing"
	"time"
)

func coldRecoveryFixture() (CheckpointColdRecoveryCommand, CheckpointColdRecoveryResult) {
	_, _, _, a := prelaunchFixture()
	c := CheckpointColdRecoveryCommand{Version: 1, Abort: a, Identity: checkpoint.ResumeIdentity{OperationID: strings.Repeat("c", 32), AssignmentID: strings.Repeat("d", 32), AssignmentEpoch: 1, MachineGeneration: a.Command.Resume.Identity.MachineGeneration + 1, NodeGenerationSHA256: strings.Repeat("e", 64)}, IssuedAt: a.CompletedAt.Add(time.Second), ProcessLossAcknowledged: true, DiskConsistency: CheckpointColdDiskConsistency}
	s := observationFixture()
	s.OperationID = c.Identity.OperationID
	s.CommandSHA256 = c.SHA256()
	s.ProfileSHA256 = strings.Repeat("f", 64)
	s.GuestBootID = "21234567-89ab-cdef-0123-456789abcdee"
	s.Evidence.GuestBootID = s.GuestBootID
	s.RuntimeProfile = &c.Abort.Command.Resume.Manifest.Resources
	s.RuntimeProfileSHA256 = s.RuntimeProfile.SHA256()
	s.StartedAt = c.IssuedAt.Add(time.Second)
	compat := c.Abort.Command.Resume.Manifest.Compatibility
	compat.MicrocodeFingerprintSHA256 = strings.Repeat("4", 64)
	r := CheckpointColdRecoveryResult{Version: 1, Command: c, Status: s, Runtime: checkpointRuntimeFixture(c.Identity.OperationID, c.SHA256(), compat.HostBootID), CurrentCompatibility: compat, CompletedAt: s.StartedAt.Add(time.Second), ProcessStateLost: true}
	return c, r
}
func TestCheckpointColdRecoveryAuthorityAndFreshBoot(t *testing.T) {
	c, r := coldRecoveryFixture()
	if !c.Valid() || !r.ValidFor(c) {
		t.Fatal("fixture")
	}
	for name, change := range map[string]func(*CheckpointColdRecoveryCommand){
		"no acknowledgement": func(c *CheckpointColdRecoveryCommand) { c.ProcessLossAcknowledged = false },
		"wrong consistency":  func(c *CheckpointColdRecoveryCommand) { c.DiskConsistency = "application_consistent" },
		"reuse generation":   func(c *CheckpointColdRecoveryCommand) { c.Identity.MachineGeneration-- },
		"reuse owner": func(c *CheckpointColdRecoveryCommand) {
			c.Identity.OperationID = c.Abort.Command.Resume.Manifest.Source.DiskOwnerOperationID
		},
		"reuse assignment": func(c *CheckpointColdRecoveryCommand) {
			c.Identity.AssignmentID = c.Abort.Command.Resume.Identity.AssignmentID
		},
		"before fence":   func(c *CheckpointColdRecoveryCommand) { c.IssuedAt = c.Abort.CompletedAt.Add(-time.Second) },
		"unbound source": func(c *CheckpointColdRecoveryCommand) { c.Abort.SourceExit.ReceiptSHA256 = strings.Repeat("1", 64) },
	} {
		t.Run(name, func(t *testing.T) {
			b := c
			change(&b)
			if b.Valid() {
				t.Fatal("unsafe command")
			}
		})
	}
	for name, change := range map[string]func(*CheckpointColdRecoveryResult){
		"same boot": func(r *CheckpointColdRecoveryResult) {
			r.Status.GuestBootID = c.Abort.Command.Resume.Manifest.Source.GuestBootID
		},
		"memory continuity": func(r *CheckpointColdRecoveryResult) { r.ProcessStateLost = false },
		"other hostboot": func(r *CheckpointColdRecoveryResult) {
			r.CurrentCompatibility.HostBootID = "31234567-89ab-cdef-0123-456789abcdee"
		},
		"changed kernel": func(r *CheckpointColdRecoveryResult) { r.CurrentCompatibility.HostKernel += " changed" },
		"changed devices": func(r *CheckpointColdRecoveryResult) {
			r.CurrentCompatibility.DeviceLayoutSHA256 = strings.Repeat("2", 64)
		},
		"wrong runtime": func(r *CheckpointColdRecoveryResult) { r.Runtime.CommandSHA256 = strings.Repeat("2", 64) },
		"early result":  func(r *CheckpointColdRecoveryResult) { r.CompletedAt = c.IssuedAt },
	} {
		t.Run(name, func(t *testing.T) {
			b := r
			change(&b)
			if b.ValidFor(c) {
				t.Fatal("unsafe result")
			}
		})
	}
}
func TestCheckpointColdRecoveryCleanupBinding(t *testing.T) {
	c, r := coldRecoveryFixture()
	s := c.Abort.Command.Resume.Manifest.Source
	q := CheckpointCleanupCommand{Version: 1, OperationID: strings.Repeat("b", 32), MachineID: s.MachineID, NodeID: s.NodeID, NodeGenerationSHA256: c.Identity.NodeGenerationSHA256, StartOperationID: s.StartOperationID, StartCommandSHA256: s.StartCommandSHA256, DiskOwnerOperationID: s.DiskOwnerOperationID, ProfileSHA256: s.ProfileSHA256, Abort: &c.Abort, Cold: &r, Checkpoints: []CheckpointPin{{c.Abort.Command.Resume.Manifest.CheckpointID, c.Abort.Command.Resume.ManifestSHA256}}}
	if !q.Valid() {
		t.Fatal("cleanup fixture")
	}
	b := q
	b.StartOperationID = c.Identity.OperationID
	if b.Valid() {
		t.Fatal("fabricated source deletion")
	}
	b = q
	b.Abort = nil
	if b.Valid() {
		t.Fatal("unbound abort")
	}
	b = q
	b.NodeGenerationSHA256 = s.NodeGenerationSHA256
	if b.Valid() {
		t.Fatal("old node authority")
	}
}
