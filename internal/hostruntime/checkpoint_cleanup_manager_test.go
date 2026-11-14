package hostruntime

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckpointCleanupAdmissionRequiresEntireExactInactiveLineage(t *testing.T) {
	p, s, _, _ := checkpointProjectionFixture(t)
	c := CheckpointCleanupCommand{Version: 1, OperationID: strings.Repeat("9", 32), MachineID: s.Manifest.Source.MachineID, NodeID: s.Manifest.Source.NodeID, NodeGenerationSHA256: s.Manifest.Source.NodeGenerationSHA256, StartOperationID: s.Manifest.Source.StartOperationID, StartCommandSHA256: s.Manifest.Source.StartCommandSHA256, DiskOwnerOperationID: s.Manifest.Source.DiskOwnerOperationID, ProfileSHA256: profileHash(p), Checkpoints: []CheckpointPin{{CheckpointID: s.Manifest.CheckpointID, ManifestSHA256: s.Manifest.SHA256()}}}
	g, e := readCheckpointProjection(context.Background(), p)
	if e != nil || !checkpointCleanupMatches(c, p, g) {
		t.Fatal("valid inactive lineage refused", e)
	}
	for _, mutate := range []func(*CheckpointCleanupCommand){
		func(v *CheckpointCleanupCommand) {
			v.Checkpoints = []CheckpointPin{{CheckpointID: s.Manifest.CheckpointID, ManifestSHA256: strings.Repeat("f", 64)}}
		},
		func(v *CheckpointCleanupCommand) { v.StartCommandSHA256 = strings.Repeat("f", 64) },
		func(v *CheckpointCleanupCommand) { v.DiskOwnerOperationID = strings.Repeat("f", 32) },
		func(v *CheckpointCleanupCommand) { v.NodeGenerationSHA256 = strings.Repeat("f", 64) },
	} {
		bad := c
		mutate(&bad)
		m := &PersistentManager{ctx: context.Background(), p: p}
		if _, e = m.CleanupCheckpoint(context.Background(), bad); e == nil {
			t.Fatal("mismatched destructive authority accepted")
		}
		if _, e = os.Stat(filepath.Join(p.Workspace, "checkpoint-deletions")); !os.IsNotExist(e) {
			t.Fatal("invalid authority wrote cleanup intent", e)
		}
	}
	g.active = true
	if checkpointCleanupMatches(c, p, g) {
		t.Fatal("live/uncertain owner admitted cleanup")
	}
}
