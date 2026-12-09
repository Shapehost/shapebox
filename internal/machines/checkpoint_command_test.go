package machines

import (
	"encoding/json"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"strings"
	"testing"
	"time"
)

func TestCheckpointMachineCommandBindsEntireOuterEnvelope(t *testing.T) {
	c := snapshotCommandFixture()
	oldHash := c.SHA256()
	var a hostruntime.RuntimeArtifacts
	_ = json.Unmarshal(c.Artifacts, &a)
	shape := c.Template.EffectiveRuntimeProfile()
	h := strings.Repeat("f", 64)
	now := time.Date(2026, 11, 14, 12, 0, 0, 0, time.UTC)
	s := checkpoint.Source{ProjectID: strings.Repeat("e", 32), MachineID: c.MachineID, Generation: 1, AssignmentID: c.AssignmentID, AssignmentEpoch: 1, NodeID: c.NodeID, NodeGenerationSHA256: c.NodeGeneration, StartOperationID: c.OperationID, StartCommandSHA256: oldHash, SuspendOperationID: strings.Repeat("1", 32), SuspendCommandSHA256: h, DiskOwnerOperationID: c.OperationID, ArtifactPolicyID: c.Template.ArtifactPolicyID, NetworkMode: c.Template.EffectiveNetworkMode(), ProfileSHA256: h, RuntimeProfileSHA256: shape.SHA256(), KernelSHA256: a.Kernel, RootFSSHA256: a.RootFS, DataDiskSHA256: a.DataDisk, FirecrackerSHA256: a.Firecracker, JailerSHA256: a.Jailer, GuestBootID: "01234567-89ab-cdef-0123-456789abcdef"}
	compat := checkpoint.Compatibility{Architecture: "amd64", HostID: "host", HostBootID: s.GuestBootID, HostKernel: "6.8", CPUFingerprintSHA256: h, MicrocodeFingerprintSHA256: h, FirecrackerVersion: "1.16", JailerVersion: "1.16", DeviceLayoutSHA256: h}
	m := checkpoint.Manifest{Version: 1, Kind: "execution", Durability: "local-only", SnapshotType: "full", CheckpointID: strings.Repeat("2", 32), Source: s, Compatibility: compat, Resources: shape, CreatedAt: now, Artifacts: checkpoint.Artifacts{Root: checkpoint.Artifact{Bytes: 64 << 20, SHA256: h}, Data: checkpoint.Artifact{Bytes: 64 << 20, SHA256: h}, Memory: checkpoint.Artifact{Bytes: shape.MemoryMiB << 20, SHA256: h}, State: checkpoint.Artifact{Bytes: 4096, SHA256: h}}}
	c.Version = 5
	c.Action = "machine.resume"
	c.PreviousOperationID = c.OperationID
	c.PreviousCommandSHA256 = oldHash
	c.DiskOwnerOperationID = c.OperationID
	c.OperationID = strings.Repeat("3", 32)
	c.AssignmentID = strings.Repeat("4", 32)
	c.Generation = 2
	r := hostruntime.ResumeCommand{Version: 1, ProfileSHA256: h, Manifest: m, ManifestSHA256: m.SHA256(), Identity: checkpoint.ResumeIdentity{OperationID: c.OperationID, AssignmentID: c.AssignmentID, AssignmentEpoch: 1, MachineGeneration: 2, NodeGenerationSHA256: c.NodeGeneration}, CurrentCompatibility: compat, IssuedAt: now.Add(time.Second)}
	c.CheckpointResume = &r
	r.MachineCommandSHA256 = c.MachineCommandPreimageSHA256()
	if !c.Valid() || c.SHA256() != r.SHA256() {
		t.Fatal("valid bound resume rejected")
	}
	bad := c
	bad.Template.Name = "other"
	if bad.Valid() || bad.SHA256() != "" {
		t.Fatal("outer field bypassed authority")
	}
	bad = c
	bad.AssignmentID = strings.Repeat("5", 32)
	if bad.Valid() {
		t.Fatal("assignment mismatch accepted")
	}
	raw, _ := json.Marshal(snapshotCommandFixture())
	if strings.Contains(string(raw), "checkpoint_resume") {
		t.Fatal("legacy JSON changed")
	}
	t.Run("retry requires exact predecessor chain", func(t *testing.T) {
		identity := r.ResumeIdentity()
		exit := checkpoint.ExitProof{Runtime: checkpoint.RuntimeIdentity{OperationID: m.Source.StartOperationID, CommandSHA256: m.Source.StartCommandSHA256, HostBootID: compat.HostBootID, PID: 123, StartTicks: 1, CgroupDevice: 1, CgroupInode: 2}, ReceiptSHA256: h, ExitedAt: now}
		owner := checkpoint.Ownership{Version: 1, CheckpointID: m.CheckpointID, ManifestSHA256: m.SHA256(), Revision: 2, Phase: "resume_claimed", SourceExit: &exit, Resume: &identity}
		record := checkpoint.UnlaunchedResumeRetirement{Version: 1, Resume: identity, ManifestSHA256: m.SHA256(), ReceiptSHA256: h, QuarantineSHA256: h, RetainedDiskMiB: 1, RetiredAt: now.Add(2 * time.Second)}
		retryOwner, err := owner.WithUnlaunchedRetirement(m, record)
		if err != nil {
			t.Fatal(err)
		}
		next := c
		nr := r
		next.PreviousOperationID = c.OperationID
		next.PreviousCommandSHA256 = c.SHA256()
		next.OperationID = strings.Repeat("6", 32)
		next.AssignmentID = strings.Repeat("7", 32)
		next.Generation++
		nr.Version = 2
		nr.RetryOwnership = &retryOwner
		nr.IssuedAt = now.Add(3 * time.Second)
		nr.Identity = checkpoint.ResumeIdentity{OperationID: next.OperationID, AssignmentID: next.AssignmentID, AssignmentEpoch: 1, MachineGeneration: next.Generation, NodeGenerationSHA256: next.NodeGeneration, PreviousRetirementSHA256: record.SHA256()}
		next.CheckpointResume = &nr
		nr.MachineCommandSHA256 = next.MachineCommandPreimageSHA256()
		if !next.Valid() {
			t.Fatal("complete retry chain rejected")
		}
		for _, kind := range []string{"source predecessor", "wrong hash", "generation gap", "missing history"} {
			t.Run(kind, func(t *testing.T) {
				bad := next
				br := nr
				bad.CheckpointResume = &br
				switch kind {
				case "source predecessor":
					bad.PreviousOperationID = m.Source.StartOperationID
				case "wrong hash":
					bad.PreviousCommandSHA256 = strings.Repeat("0", 64)
				case "generation gap":
					bad.Generation++
					br.Identity.MachineGeneration++
				case "missing history":
					br.RetryOwnership = nil
				}
				br.MachineCommandSHA256 = bad.MachineCommandPreimageSHA256()
				if bad.Valid() {
					t.Fatal("invalid retry accepted")
				}
			})
		}
	})

}
