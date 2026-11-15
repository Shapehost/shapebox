//go:build linux

package hostruntime

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func configureInventoryLane(t *testing.T, q *RecoveryInventoryRequest) {
	lane, e := laneWorkspace(q.FleetProfile)
	if e != nil {
		t.Fatal(e)
	}
	generation := q.OldGeneration
	generation.ProfileSHA256 = profileHash(lane)
	identity := inventoryObject(t, lane.Workspace)
	generation.WorkspaceDevice = identity.Device
	generation.WorkspaceInode = identity.Inode
	generation.RuntimeProfile = lane.RuntimeProfile
	generation.RuntimeProfileSHA256 = lane.RuntimeProfileSHA256
	generation.Artifacts = &RuntimeArtifacts{Architecture: generation.Architecture, Helper: generation.HelperSHA256, Firecracker: lane.Firecracker.SHA256, Jailer: lane.Jailer.SHA256, Kernel: lane.Kernel.SHA256, RootFS: lane.RootFS.SHA256, DataDisk: lane.DataDisk.SHA256, Initrd: lane.Initrd.SHA256}
	_, runner := fixture(t)
	runner.e.GuestReady = false
	receipt, e := run(context.Background(), lane, testID, runner, func(context.Context, Profile) (HostGeneration, error) { return generation, nil })
	if e != nil || receipt.Success {
		t.Fatal("terminal qualification fixture", e)
	}
	if e = os.MkdirAll(filepath.Join(lane.Workspace, "runs"), 0700); e != nil {
		t.Fatal(e)
	}
	q.Version = 2
	q.GenerationWorkspaceRole = RecoveryQualificationLane
	q.OldGeneration = *receipt.HostGeneration
}
func TestRebootInventoryQualifiedLaneWarmSources(t *testing.T) {
	q, suspended, _, _ := inventoryWarmFixtureConfigured(t, func(q *RecoveryInventoryRequest) { configureInventoryLane(t, q) })
	before, _ := json.Marshal(q.OldGeneration)
	graph, e := InspectRecoveryInventory(context.Background(), q)
	if e != nil {
		t.Fatal(e)
	}
	after, _ := json.Marshal(q.OldGeneration)
	if string(before) != string(after) || graph.QualifiedGeneration.hash() != q.OldGeneration.hash() || suspended.Manifest.Source.NodeGenerationSHA256 != q.OldGeneration.hash() || graph.Version != 2 {
		t.Fatal("qualified generation rewritten")
	}
	for _, mode := range []string{"legacy", "unknown", "wrong inode", "wrong boot", "wrong cgroup"} {
		t.Run(mode, func(t *testing.T) {
			bad := q
			switch mode {
			case "legacy":
				bad.Version = 1
				bad.GenerationWorkspaceRole = ""
			case "unknown":
				bad.GenerationWorkspaceRole = "other"
			case "wrong inode":
				bad.OldGeneration.WorkspaceInode++
			case "wrong boot":
				bad.OldGeneration.BootID = "b0a6125a-cb90-4700-a5a9-fcc03f5e1243"
			case "wrong cgroup":
				bad.OldGeneration.CgroupInode++
			}
			if _, e := InspectRecoveryInventory(context.Background(), bad); e == nil {
				t.Fatal("foreign binding accepted")
			}
		})
	}
}
