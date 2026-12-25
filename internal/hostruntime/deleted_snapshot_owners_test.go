package hostruntime

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestDeletedSnapshotOwners(t *testing.T) {
	id := func(s string) string { return strings.Repeat(s, 32) }
	c := snapshotTestCommand()
	c.ProjectID, c.OperationID, c.SourceStartOperationID = id("b"), id("3"), id("4")
	a := DeletedSnapshotEvidence{Capture: c, Delete: SnapshotCommand{OperationID: id("5")}, Binding: RecoverySnapshotBinding{ManifestSHA256: id("e") + id("e")}}
	a.Root = SnapshotDisk{Bytes: 4096, SHA256: strings.Repeat("a", 64)}
	a.Data = SnapshotDisk{Bytes: 8192, SHA256: strings.Repeat("b", 64)}
	b := a
	b.Capture.SnapshotID, b.Capture.OperationID, b.Delete.OperationID = id("2"), id("6"), id("7")
	fork := SnapshotRestoreSpec{SnapshotID: c.SnapshotID, ManifestSHA256: a.Binding.ManifestSHA256, ProjectID: c.ProjectID, OperationID: id("1")}
	fork.Identity.MachineID = id("8")
	second := fork
	second.OperationID, second.Identity.MachineID = id("d"), id("9")
	want := []RecoveryOwnerClaim{
		{OwnerOperationID: fork.OperationID, MachineID: fork.Identity.MachineID, ProjectID: c.ProjectID},
		{OwnerOperationID: c.DiskOwnerOperationID, MachineID: c.SourceMachineID, ProjectID: c.ProjectID},
		{OwnerOperationID: second.OperationID, MachineID: second.Identity.MachineID, ProjectID: c.ProjectID},
	}
	check := func(history []DeletedSnapshotEvidence, forks []SnapshotRestoreSpec) {
		t.Helper()
		got, err := deletedSnapshotOwners(history, forks)
		if err != nil || !slices.Equal(got, want) {
			t.Fatalf("owners %v, want %v, err %v", got, want, err)
		}
	}
	check([]DeletedSnapshotEvidence{a, b}, []SnapshotRestoreSpec{second, fork})
	child := b
	child.Capture.DiskOwnerOperationID, child.Capture.SourceStartOperationID = fork.OperationID, fork.OperationID
	child.Capture.SourceMachineID, child.Capture.StopOperationID = fork.Identity.MachineID, id("0")
	child.Capture.SourceAssignmentID = id("f")
	second.SnapshotID = child.Capture.SnapshotID
	check([]DeletedSnapshotEvidence{child, a}, []SnapshotRestoreSpec{second, fork})

	refuse := func(history []DeletedSnapshotEvidence, forks ...SnapshotRestoreSpec) {
		t.Helper()
		if got, err := deletedSnapshotOwners(history, forks); got != nil || !errors.Is(err, ErrRecoveryRequired) {
			t.Fatalf("owners %v, err %v", got, err)
		}
	}
	refuse(nil)
	for _, name := range []string{"root_digest", "data_digest", "root_size", "data_size"} {
		t.Run(name, func(t *testing.T) {
			changed := b
			switch name {
			case "root_digest":
				changed.Root.SHA256 = strings.Repeat("c", 64)
			case "data_digest":
				changed.Data.SHA256 = strings.Repeat("d", 64)
			case "root_size":
				changed.Root.Bytes++
			case "data_size":
				changed.Data.Bytes++
			}
			for _, history := range [][]DeletedSnapshotEvidence{{a, changed}, {changed, a}} {
				if got, err := deletedSnapshotOwners(history, nil); got != nil || !errors.Is(err, ErrRecoveryRequired) {
					t.Fatalf("conflicting repeated capture returned owners %v, err %v", got, err)
				}
			}
		})
	}
	reused := child
	reused.Capture.SourceAssignmentID = c.SourceAssignmentID
	refuse([]DeletedSnapshotEvidence{a, reused}, fork, second)
	successor := b
	successor.Capture.SourceStartOperationID, successor.Capture.StopOperationID = id("9"), id("0")
	successor.Capture.SourceAssignmentID = id("f")
	refuse([]DeletedSnapshotEvidence{a, successor}, fork, second)
	successor.Capture.SourceGeneration++
	successor.Root.SHA256, successor.Data.SHA256 = a.Data.SHA256, a.Root.SHA256
	check([]DeletedSnapshotEvidence{a, successor}, []SnapshotRestoreSpec{fork, second})
	cycle := second
	cycle.OperationID, cycle.Identity.MachineID = c.DiskOwnerOperationID, c.SourceMachineID
	refuse([]DeletedSnapshotEvidence{child, a}, fork, cycle)
	refuse([]DeletedSnapshotEvidence{a}, fork, fork)
	for _, op := range []string{c.OperationID, a.Delete.OperationID, c.StopOperationID, c.SourceStartOperationID} {
		bad := fork
		bad.OperationID = op
		refuse([]DeletedSnapshotEvidence{a}, bad)
	}
	for name, mutate := range map[string]func(*SnapshotCommand){
		"project":        func(x *SnapshotCommand) { x.ProjectID = id("9") },
		"machine":        func(x *SnapshotCommand) { x.SourceMachineID = id("9") },
		"machine reused": func(x *SnapshotCommand) { x.DiskOwnerOperationID = id("9") },
		"node":           func(x *SnapshotCommand) { x.SourceNodeID = "other" },
		"generation":     func(x *SnapshotCommand) { x.SourceNodeGenerationSHA256 = strings.Repeat("8", 64) },
		"profile":        func(x *SnapshotCommand) { x.QualifiedProfileSHA256 = strings.Repeat("8", 64) },
		"assignment":     func(x *SnapshotCommand) { x.SourceAssignmentEpoch++ },
		"stop reused": func(x *SnapshotCommand) {
			x.SourceStartOperationID, x.SourceAssignmentID = id("9"), id("f")
			x.SourceGeneration++
		},
	} {
		t.Run(name, func(t *testing.T) { bad := b; mutate(&bad.Capture); refuse([]DeletedSnapshotEvidence{a, bad}, fork) })
	}
	for name, mutate := range map[string]func(*SnapshotRestoreSpec){
		"fork machine reused": func(x *SnapshotRestoreSpec) { x.Identity.MachineID = c.SourceMachineID },
		"fork project":        func(x *SnapshotRestoreSpec) { x.ProjectID = id("9") },
		"fork manifest":       func(x *SnapshotRestoreSpec) { x.ManifestSHA256 = strings.Repeat("0", 64) },
		"fork missing source": func(x *SnapshotRestoreSpec) { x.SnapshotID = id("9") },
	} {
		t.Run(name, func(t *testing.T) { bad := fork; mutate(&bad); refuse([]DeletedSnapshotEvidence{a}, bad) })
	}
	a.Capture.ProjectID = "project"
	refuse([]DeletedSnapshotEvidence{a})
}
