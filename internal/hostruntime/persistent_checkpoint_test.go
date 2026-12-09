package hostruntime

import (
	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/runtimeprofile"
	"strings"
	"testing"
	"time"
)

func checkpointCommandFixture() (SuspendCommand, checkpoint.Manifest, ResumeCommand) {
	id := strings.Repeat("a", 32)
	hash := strings.Repeat("b", 64)
	shape := runtimeprofile.Legacy()
	now := time.Date(2026, 11, 14, 12, 0, 0, 0, time.UTC)
	s := SuspendCommand{Version: 1, CheckpointID: strings.Repeat("c", 32), Source: checkpoint.Source{ProjectID: id, MachineID: id, Generation: 1, AssignmentID: id, AssignmentEpoch: 1, NodeID: "lab", NodeGenerationSHA256: hash, StartOperationID: id, StartCommandSHA256: hash, SuspendOperationID: strings.Repeat("d", 32), DiskOwnerOperationID: id, ArtifactPolicyID: "policy", NetworkMode: "isolated_no_nic", ProfileSHA256: hash, RuntimeProfileSHA256: shape.SHA256(), KernelSHA256: hash, RootFSSHA256: hash, DataDiskSHA256: hash, FirecrackerSHA256: hash, JailerSHA256: hash, GuestBootID: "01234567-89ab-cdef-0123-456789abcdef"}, Compatibility: checkpoint.Compatibility{Architecture: "amd64", HostID: "lab", HostBootID: "01234567-89ab-cdef-0123-456789abcdee", HostKernel: "6.8", CPUFingerprintSHA256: hash, MicrocodeFingerprintSHA256: hash, FirecrackerVersion: "1.12", JailerVersion: "1.12", DeviceLayoutSHA256: hash}, Resources: shape, IssuedAt: now}
	m := checkpoint.Manifest{Version: 1, Kind: "execution", Durability: "local-only", SnapshotType: "full", CheckpointID: s.CheckpointID, Source: s.ManifestSource(), Compatibility: s.Compatibility, Resources: shape, Artifacts: checkpoint.Artifacts{Root: checkpoint.Artifact{Bytes: 64 << 20, SHA256: hash}, Data: checkpoint.Artifact{Bytes: 64 << 20, SHA256: hash}, Memory: checkpoint.Artifact{Bytes: shape.MemoryMiB << 20, SHA256: hash}, State: checkpoint.Artifact{Bytes: 4096, SHA256: hash}}, CreatedAt: now.Add(time.Second)}
	r := ResumeCommand{Version: 1, ProfileSHA256: strings.Repeat("e", 64), Manifest: m, ManifestSHA256: m.SHA256(), Identity: checkpoint.ResumeIdentity{OperationID: strings.Repeat("f", 32), MachineGeneration: 2, AssignmentID: strings.Repeat("e", 32), AssignmentEpoch: 1, NodeGenerationSHA256: hash}, CurrentCompatibility: m.Compatibility, IssuedAt: now.Add(3 * time.Second)}
	return s, m, r
}
func checkpointRuntimeFixture(op, hash, boot string) checkpoint.RuntimeIdentity {
	return checkpoint.RuntimeIdentity{OperationID: op, CommandSHA256: hash, HostBootID: boot, PID: 2000000100, StartTicks: 123, CgroupDevice: 1, CgroupInode: 2}
}
func TestCheckpointCommandsIdentityAndNoColdFallback(t *testing.T) {
	s, m, r := checkpointCommandFixture()
	if !s.Valid() || !m.Valid() || !r.Valid() || s.SHA256() == "" || r.SHA256() == "" {
		t.Fatal("fixture")
	}
	if s.ManifestSource().SuspendCommandSHA256 != s.SHA256() || r.ResumeIdentity().CommandSHA256 != r.SHA256() {
		t.Fatal("derived identity")
	}
	for name, mutate := range map[string]func(*ResumeCommand){"manifest pin": func(c *ResumeCommand) { c.ManifestSHA256 = strings.Repeat("f", 64) }, "missing checkpoint": func(c *ResumeCommand) { c.Manifest = checkpoint.Manifest{} }, "host drift": func(c *ResumeCommand) { c.CurrentCompatibility.HostKernel = "other" }, "generation skip": func(c *ResumeCommand) { c.Identity.MachineGeneration = 3 }, "epoch increment": func(c *ResumeCommand) { c.Identity.AssignmentEpoch = 2 }, "assignment reused": func(c *ResumeCommand) { c.Identity.AssignmentID = m.Source.AssignmentID }, "node drift": func(c *ResumeCommand) { c.Identity.NodeGenerationSHA256 = strings.Repeat("a", 64) }, "selfhash": func(c *ResumeCommand) { c.Identity.CommandSHA256 = c.SHA256() }, "early": func(c *ResumeCommand) { c.IssuedAt = s.IssuedAt }, "profile absent": func(c *ResumeCommand) { c.ProfileSHA256 = "" }} {
		t.Run(name, func(t *testing.T) {
			c := r
			mutate(&c)
			if c.Valid() || c.SHA256() != "" {
				t.Fatal("invalid resume")
			}
		})
	}
	bad := s
	bad.Source.SuspendCommandSHA256 = s.SHA256()
	if bad.Valid() {
		t.Fatal("circular hash accepted")
	}
	changed := r
	changed.ProfileSHA256 = strings.Repeat("a", 64)
	if !changed.Valid() || changed.SHA256() == r.SHA256() {
		t.Fatal("target profile unbound")
	}
	changed = r
	changed.IssuedAt = r.IssuedAt.In(time.FixedZone("offset", 3600))
	if changed.Valid() || changed.SHA256() != r.SHA256() {
		t.Fatal("time canonicalization")
	}
}
func TestCheckpointResultsRequireExactEvidence(t *testing.T) {
	s, m, c := checkpointCommandFixture()
	result := SuspendResult{Version: 1, Command: s, Manifest: m, SourceExit: checkpoint.ExitProof{Runtime: checkpointRuntimeFixture(s.Source.StartOperationID, s.Source.StartCommandSHA256, s.Compatibility.HostBootID), ReceiptSHA256: strings.Repeat("b", 64), ExitedAt: m.CreatedAt.Add(time.Second)}, CompletedAt: c.IssuedAt}
	if !result.ValidFor(s) {
		t.Fatal("suspend result")
	}
	bad := result
	bad.SourceExit.Runtime.CommandSHA256 = strings.Repeat("e", 64)
	if bad.ValidFor(s) {
		t.Fatal("foreign source exit")
	}
	bad = result
	bad.Manifest.Source.Generation++
	if bad.ValidFor(s) {
		t.Fatal("mixed manifest generation")
	}
	bad = result
	bad.CompletedAt = m.CreatedAt
	if bad.ValidFor(s) {
		t.Fatal("completion before exit")
	}
	status := observationFixture()
	status.RuntimeProfile = &c.Manifest.Resources
	status.RuntimeProfileSHA256 = c.Manifest.Resources.SHA256()
	status.OperationID = c.Identity.OperationID
	status.CommandSHA256 = c.SHA256()
	status.ProfileSHA256 = c.ProfileSHA256
	status.StartedAt = c.IssuedAt.Add(time.Second)
	resumed := ResumeResult{Version: 1, Command: c, Status: status, Runtime: checkpointRuntimeFixture(c.Identity.OperationID, c.SHA256(), c.CurrentCompatibility.HostBootID), CompletedAt: status.StartedAt.Add(time.Second)}
	if !resumed.ValidFor(c) {
		t.Fatal("resume result")
	}
	other := resumed
	other.Status.ProfileSHA256 = m.Source.ProfileSHA256
	if other.ValidFor(c) {
		t.Fatal("old profile accepted")
	}
	other = resumed
	other.Status.GuestBootID = "01234567-89ab-cdef-0123-456789abcdea"
	other.Status.Evidence.GuestBootID = other.Status.GuestBootID
	if other.ValidFor(c) {
		t.Fatal("cold boot accepted")
	}
	other = resumed
	other.Status.State = "stopped"
	if other.ValidFor(c) {
		t.Fatal("stopped accepted")
	}
	other = resumed
	other.Runtime.HostBootID = s.Source.GuestBootID
	if other.ValidFor(c) {
		t.Fatal("wrong host boot")
	}
}
