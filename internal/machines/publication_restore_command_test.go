package machines

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/guestbootstrap"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

func publicationRestoreCommandFixture() Command {
	c := snapshotCommandFixture()
	var a hostruntime.RuntimeArtifacts
	_ = json.Unmarshal(c.Artifacts, &a)
	a.Initrd = strings.Repeat("9", 64)
	c.Artifacts, _ = json.Marshal(a)
	now := time.Now().UTC()
	sc := hostruntime.SnapshotCommand{Version: 1, Action: "create", OperationID: strings.Repeat("1", 32), SnapshotID: strings.Repeat("2", 32), ProjectID: "project", SourceMachineID: strings.Repeat("3", 32), SourceGeneration: 1, SourceAssignmentID: strings.Repeat("4", 32), SourceAssignmentEpoch: 1, SourceStartOperationID: strings.Repeat("5", 32), SourceStartCommandSHA256: strings.Repeat("6", 64), DiskOwnerOperationID: strings.Repeat("5", 32), SourceNodeID: "source", SourceNodeGenerationSHA256: strings.Repeat("7", 64), StopOperationID: strings.Repeat("8", 32), ShutdownEvidenceSHA256: strings.Repeat("9", 64), QualifiedProfileSHA256: strings.Repeat("a", 64), ArtifactPolicyID: c.Template.ArtifactPolicyID, InitrdSHA256: a.Initrd, KernelSHA256: a.Kernel, RootFSSHA256: a.RootFS, DataDiskSHA256: a.DataDisk, IssuedAt: now}
	m := hostruntime.SnapshotManifest{Version: 1, Command: sc, Consistency: "offline", Durability: "local_ready", Root: hostruntime.SnapshotDisk{Bytes: 128 << 20, SHA256: strings.Repeat("b", 64)}, Data: hostruntime.SnapshotDisk{Bytes: 128 << 20, SHA256: strings.Repeat("c", 64)}, CreatedAt: now}
	c.Version = 4
	c.Action = "machine.restore.publication"
	c.RestoreProjectID = "project"
	c.SnapshotID = sc.SnapshotID
	c.SnapshotManifestSHA256 = m.SHA256()
	c.RestoreIdentity = &guestbootstrap.RestoreIdentity{Version: 1, SnapshotID: c.SnapshotID, MachineID: c.MachineID, OperationID: c.OperationID, Nonce: strings.Repeat("7", 64)}
	c.PublicationRestore = &hostruntime.PublicationRestoreSource{PublicationID: strings.Repeat("d", 32), PublicationManifestSHA256: strings.Repeat("e", 64), BackendID: "lab", BackendConfigSHA256: strings.Repeat("f", 64), BackendScope: "local", Snapshot: m}
	return c
}
func TestPublicationRestoreCommandPinsAndLegacyHashes(t *testing.T) {
	legacy := snapshotCommandFixture()
	raw, _ := json.Marshal(legacy)
	if strings.Contains(string(raw), "publication_restore") {
		t.Fatal("legacy wire changed")
	}
	c := publicationRestoreCommandFixture()
	if !c.Valid() {
		t.Fatal("valid publication restore rejected")
	}
	spec, e := c.PublicationRestoreSpec()
	if e != nil || !spec.Valid() || spec.Restore.CommandSHA256 != c.SHA256() {
		t.Fatal(e)
	}
	hash := c.SHA256()
	for _, kind := range []string{"project", "snapshot", "manifest", "publication-digest", "policy", "kernel", "identity", "version", "source"} {
		t.Run(kind, func(t *testing.T) {
			bad := c
			source := *c.PublicationRestore
			bad.PublicationRestore = &source
			identity := *c.RestoreIdentity
			bad.RestoreIdentity = &identity
			switch kind {
			case "project":
				bad.RestoreProjectID = "foreign"
			case "snapshot":
				bad.SnapshotID = strings.Repeat("0", 32)
			case "manifest":
				bad.SnapshotManifestSHA256 = strings.Repeat("0", 64)
			case "publication-digest":
				source.PublicationManifestSHA256 = "bad"
			case "policy":
				bad.Template.ArtifactPolicyID = "other"
			case "kernel":
				var a hostruntime.RuntimeArtifacts
				_ = json.Unmarshal(bad.Artifacts, &a)
				a.Kernel = strings.Repeat("0", 64)
				bad.Artifacts, _ = json.Marshal(a)
			case "identity":
				identity.OperationID = strings.Repeat("0", 32)
			case "version":
				bad.Version = 3
				bad.Action = "machine.restore"
			case "source":
				bad.PublicationRestore = nil
			}
			if bad.Valid() {
				t.Fatal("invalid origin accepted", kind)
			}
		})
	}
	c.Version = 2
	c.Action = "machine.start"
	c.Generation = 2
	c.PreviousOperationID = c.OperationID
	c.PreviousCommandSHA256 = hash
	c.DiskOwnerOperationID = c.OperationID
	c.OperationID = strings.Repeat("0", 32)
	if !c.Valid() {
		t.Fatal("coldstart origin rejected")
	}
	if _, e = c.PublicationRestoreSpec(); e == nil {
		t.Fatal("coldstart granted reimport spec")
	}
}
