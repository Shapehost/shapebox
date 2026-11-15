package hostruntime

import (
	"strings"
	"testing"
	"time"
)

func TestCheckpointColdDisposalBindings(t *testing.T) {
	cold, running := coldRecoveryFixture()
	c := CheckpointColdDisposalCommand{Version: 1, OperationID: strings.Repeat("7", 32), Cold: cold, IssuedAt: cold.IssuedAt.Add(time.Second)}
	r := CheckpointColdDisposalResult{Version: 1, Command: c, FenceSHA256: c.FenceSHA256(), ColdCommandSHA256: cold.SHA256(), NoLaunchVerified: true, ArtifactsRemoved: true, CompletedAt: c.IssuedAt.Add(time.Second)}
	if !c.Valid() || !r.ValidFor(c) {
		t.Fatal("unallocated disposal fixture")
	}
	allocated := r
	allocated.TargetAllocated = true
	allocated.TargetProfileSHA256 = strings.Repeat("9", 64)
	if !allocated.ValidFor(c) {
		t.Fatal("allocated disposal refused")
	}
	for name, mutate := range map[string]func(*CheckpointColdDisposalResult){
		"foreign command":           func(r *CheckpointColdDisposalResult) { r.Command.OperationID = strings.Repeat("8", 32) },
		"foreign fence":             func(r *CheckpointColdDisposalResult) { r.FenceSHA256 = strings.Repeat("8", 64) },
		"foreign cold":              func(r *CheckpointColdDisposalResult) { r.ColdCommandSHA256 = strings.Repeat("8", 64) },
		"unknown launch":            func(r *CheckpointColdDisposalResult) { r.NoLaunchVerified = false },
		"payload retained":          func(r *CheckpointColdDisposalResult) { r.ArtifactsRemoved = false },
		"unallocated profile":       func(r *CheckpointColdDisposalResult) { r.TargetProfileSHA256 = strings.Repeat("8", 64) },
		"allocated missing profile": func(r *CheckpointColdDisposalResult) { r.TargetAllocated = true },
		"early":                     func(r *CheckpointColdDisposalResult) { r.CompletedAt = c.IssuedAt.Add(-time.Second) },
	} {
		t.Run(name, func(t *testing.T) {
			bad := r
			mutate(&bad)
			if bad.ValidFor(c) {
				t.Fatal("unsafe receipt accepted")
			}
		})
	}
	bad := c
	bad.OperationID = cold.Identity.OperationID
	if bad.Valid() {
		t.Fatal("reused operation")
	}
	bad = c
	bad.IssuedAt = cold.IssuedAt.Add(-time.Second)
	if bad.Valid() {
		t.Fatal("early command")
	}
	s := cold.Abort.Command.Resume.Manifest.Source
	q := CheckpointCleanupCommand{Version: 1, OperationID: strings.Repeat("6", 32), MachineID: s.MachineID, NodeID: s.NodeID, NodeGenerationSHA256: cold.Identity.NodeGenerationSHA256, StartOperationID: s.StartOperationID, StartCommandSHA256: s.StartCommandSHA256, DiskOwnerOperationID: s.DiskOwnerOperationID, ProfileSHA256: s.ProfileSHA256, Abort: &cold.Abort, Disposal: &r, Checkpoints: []CheckpointPin{{cold.Abort.Command.Resume.Manifest.CheckpointID, cold.Abort.Command.Resume.ManifestSHA256}}}
	if !q.Valid() {
		t.Fatal("source cleanup refused")
	}
	q.Cold = &running
	if q.Valid() {
		t.Fatal("running and disposed proofs mixed")
	}
	q.Cold = nil
	q.StartOperationID = cold.Identity.OperationID
	if q.Valid() {
		t.Fatal("invented target deletion")
	}
}
