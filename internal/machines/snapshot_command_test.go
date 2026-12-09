package machines

import (
	"encoding/json"
	"github.com/shapehost/shapebox/internal/guestbootstrap"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"strings"
	"testing"
)

func snapshotCommandFixture() Command {
	a := hostruntime.RuntimeArtifacts{Architecture: "amd64", Helper: strings.Repeat("1", 64), Firecracker: strings.Repeat("2", 64), Jailer: strings.Repeat("3", 64), Kernel: strings.Repeat("4", 64), RootFS: strings.Repeat("5", 64), DataDisk: strings.Repeat("6", 64)}
	raw, _ := json.Marshal(a)
	return Command{Version: 1, Action: "machine.create", MachineID: strings.Repeat("a", 32), OperationID: strings.Repeat("b", 32), AssignmentID: strings.Repeat("c", 32), NodeID: "node", NodeGeneration: strings.Repeat("d", 64), Epoch: 1, Generation: 1, Template: TemplateSpec{Name: "lab", Pool: "lab", ArtifactPolicyID: "policy", VCPUs: 1, MemoryMiB: 256, OverheadMiB: 512, DiskMiB: 256, SnapshotMiB: 512}, Artifacts: raw, ReservedVCPUs: 1, ReservedMemoryMiB: 768, ReservedDiskMiB: 768}
}
func TestSnapshotRestoreCommandExactIdentityAndLegacyOmission(t *testing.T) {
	c := snapshotCommandFixture()
	if !c.Valid() {
		t.Fatal("legacy fixture")
	}
	raw, _ := json.Marshal(c)
	for _, field := range []string{"restore_project_id", "snapshot_id", "snapshot_manifest_sha256", "restore_identity"} {
		if strings.Contains(string(raw), field) {
			t.Fatal("historical wire changed", field)
		}
	}
	legacyHash := c.SHA256()
	c.RestoreProjectID = "project"
	if c.Valid() {
		t.Fatal("stray restore field accepted")
	}
	c.RestoreProjectID = ""
	if c.SHA256() != legacyHash {
		t.Fatal("legacy hash drift")
	}
	c.Version = 3
	c.Action = "machine.restore"
	c.RestoreProjectID = "project"
	c.SnapshotID = strings.Repeat("e", 32)
	c.SnapshotManifestSHA256 = strings.Repeat("f", 64)
	c.RestoreIdentity = &guestbootstrap.RestoreIdentity{Version: 1, SnapshotID: c.SnapshotID, MachineID: c.MachineID, OperationID: c.OperationID, Nonce: strings.Repeat("7", 64)}
	if c.Valid() {
		t.Fatal("restore without pinned initrd accepted")
	}
	var a hostruntime.RuntimeArtifacts
	if e := json.Unmarshal(c.Artifacts, &a); e != nil {
		t.Fatal(e)
	}
	a.Initrd = strings.Repeat("9", 64)
	c.Artifacts, _ = json.Marshal(a)
	if !c.Valid() {
		t.Fatal("valid restore denied")
	}
	for _, field := range []string{"machine", "snapshot", "operation", "nonce", "project"} {
		bad := c
		identity := *c.RestoreIdentity
		bad.RestoreIdentity = &identity
		switch field {
		case "machine":
			identity.MachineID = strings.Repeat("0", 32)
		case "snapshot":
			identity.SnapshotID = strings.Repeat("0", 32)
		case "operation":
			identity.OperationID = strings.Repeat("0", 32)
		case "nonce":
			identity.Nonce = "bad"
		case "project":
			bad.RestoreProjectID = ""
		}
		if bad.Valid() {
			t.Fatal("unbound identity accepted", field)
		}
	}
	original := *c.RestoreIdentity
	c.Version = 2
	c.Action = "machine.start"
	c.Generation = 2
	c.PreviousOperationID = c.OperationID
	c.PreviousCommandSHA256 = c.SHA256()
	c.DiskOwnerOperationID = c.OperationID
	c.OperationID = strings.Repeat("8", 32)
	if !c.Valid() || *c.RestoreIdentity != original {
		t.Fatal("coldstart must retain original fork identity")
	}
}
