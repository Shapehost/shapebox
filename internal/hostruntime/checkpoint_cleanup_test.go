package hostruntime

import (
	"strings"
	"testing"
	"time"
)

func TestCheckpointCleanupBindsEveryManifestAndExecution(t *testing.T) {
	c := CheckpointCleanupCommand{Version: 1, OperationID: strings.Repeat("a", 32), MachineID: strings.Repeat("b", 32), NodeID: "node", NodeGenerationSHA256: strings.Repeat("c", 64), StartOperationID: strings.Repeat("d", 32), StartCommandSHA256: strings.Repeat("e", 64), DiskOwnerOperationID: strings.Repeat("f", 32), ProfileSHA256: strings.Repeat("1", 64), Checkpoints: []CheckpointPin{{strings.Repeat("2", 32), strings.Repeat("3", 64)}}}
	now := time.Now().UTC()
	r := CheckpointCleanupResult{Version: 1, Command: c, Deleted: DeleteReceipt{Version: 1, Scope: "persistent_linux_delete", OriginalOperationID: c.StartOperationID, CommandSHA256: c.StartCommandSHA256, DeleteOperationID: c.OperationID, ProfileSHA256: c.ProfileSHA256, DeletedAt: now, RuntimeStopped: true, DisksRemoved: true}, CompletedAt: now, ArtifactsRemoved: true}
	if !c.Valid() || !r.ValidFor(c) {
		t.Fatal("fixture")
	}
	bad := c
	bad.Checkpoints = []CheckpointPin{{strings.Repeat("2", 32), strings.Repeat("4", 64)}}
	if bad.SHA256() == c.SHA256() || r.ValidFor(bad) {
		t.Fatal("manifest pin not bound")
	}
	bad = c
	bad.Checkpoints = append([]CheckpointPin{}, c.Checkpoints...)
	bad.Checkpoints = append(bad.Checkpoints, bad.Checkpoints[0])
	if bad.Valid() {
		t.Fatal("duplicate checkpoint")
	}
	r.ArtifactsRemoved = false
	if r.ValidFor(c) {
		t.Fatal("unremoved artifacts accepted")
	}
	r.ArtifactsRemoved = true
	r.Deleted.CommandSHA256 = strings.Repeat("f", 64)
	if r.ValidFor(c) {
		t.Fatal("wrong source deletion accepted")
	}
}
