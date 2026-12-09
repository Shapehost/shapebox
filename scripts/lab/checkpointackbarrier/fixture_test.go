package checkpointackbarrier

import (
	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/runtimeprofile"
	"strings"
	"time"
)

func checkpointCommandFixture() (hostruntime.SuspendCommand, checkpoint.Manifest, hostruntime.ResumeCommand) {
	id := strings.Repeat("a", 32)
	hash := strings.Repeat("b", 64)
	shape := runtimeprofile.Legacy()
	now := time.Date(2026, 11, 14, 12, 0, 0, 0, time.UTC)
	s := hostruntime.SuspendCommand{Version: 1, CheckpointID: strings.Repeat("c", 32), Source: checkpoint.Source{ProjectID: id, MachineID: id, Generation: 1, AssignmentID: id, AssignmentEpoch: 1, NodeID: strings.Repeat("a", 32), NodeGenerationSHA256: hash, StartOperationID: id, StartCommandSHA256: hash, SuspendOperationID: strings.Repeat("d", 32), DiskOwnerOperationID: id, ArtifactPolicyID: "policy", NetworkMode: "isolated_no_nic", ProfileSHA256: hash, RuntimeProfileSHA256: shape.SHA256(), KernelSHA256: hash, RootFSSHA256: hash, DataDiskSHA256: hash, FirecrackerSHA256: hash, JailerSHA256: hash, GuestBootID: "01234567-89ab-cdef-0123-456789abcdef"}, Compatibility: checkpoint.Compatibility{Architecture: "amd64", HostID: "lab", HostBootID: "01234567-89ab-cdef-0123-456789abcdee", HostKernel: "6.8", CPUFingerprintSHA256: hash, MicrocodeFingerprintSHA256: hash, FirecrackerVersion: "1.12", JailerVersion: "1.12", DeviceLayoutSHA256: hash}, Resources: shape, IssuedAt: now}
	m := checkpoint.Manifest{Version: 1, Kind: "execution", Durability: "local-only", SnapshotType: "full", CheckpointID: s.CheckpointID, Source: s.ManifestSource(), Compatibility: s.Compatibility, Resources: shape, Artifacts: checkpoint.Artifacts{Root: checkpoint.Artifact{Bytes: 64 << 20, SHA256: hash}, Data: checkpoint.Artifact{Bytes: 64 << 20, SHA256: hash}, Memory: checkpoint.Artifact{Bytes: shape.MemoryMiB << 20, SHA256: hash}, State: checkpoint.Artifact{Bytes: 4096, SHA256: hash}}, CreatedAt: now.Add(time.Second)}
	r := hostruntime.ResumeCommand{Version: 1, ProfileSHA256: strings.Repeat("e", 64), Manifest: m, ManifestSHA256: m.SHA256(), Identity: checkpoint.ResumeIdentity{OperationID: strings.Repeat("f", 32), MachineGeneration: 2, AssignmentID: strings.Repeat("e", 32), AssignmentEpoch: 1, NodeGenerationSHA256: hash}, CurrentCompatibility: m.Compatibility, IssuedAt: now.Add(3 * time.Second)}
	return s, m, r
}
func checkpointRuntimeFixture(op, hash, boot string) checkpoint.RuntimeIdentity {
	return checkpoint.RuntimeIdentity{OperationID: op, CommandSHA256: hash, HostBootID: boot, PID: 100, StartTicks: 123, CgroupDevice: 1, CgroupInode: 2}
}
func observationFixture() hostruntime.PersistentStatus {
	boot := "01234567-89ab-cdef-0123-456789abcdef"
	return hostruntime.PersistentStatus{Version: 1, Scope: "persistent_linux_runtime", NetworkMode: "isolated_no_nic", OperationID: strings.Repeat("a", 32), CommandSHA256: strings.Repeat("b", 64), ProfileSHA256: strings.Repeat("c", 64), State: "running", GuestBootID: boot, StartedAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), Evidence: hostruntime.Evidence{GuestReady: true, BlockProbeVerified: true, VMState: "Running", GuestBootID: boot, RuntimeUID: 61001, SeccompMode: 2, CgroupVerified: true, NetworkNamespaceVerified: true, ChrootVerified: true, CgroupLimits: map[string]string{"memory.max": "805306368", "cpu.max": "100000 100000", "pids.max": "64"}}}
}
