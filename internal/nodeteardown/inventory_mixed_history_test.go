package nodeteardown

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/teardownproof/assignmenttest"
)

// Exercise the two comparisons used on each locked read. Interleave both
// audit-covered owners with two journal pairs and an independent warm resume.
// These observations are synthetic and do not exercise the Linux lock.
func TestMixedHistoryTerminalRefresh(t *testing.T) {
	set, pin := assignmenttest.Mixed()
	raw, err := os.ReadFile("../hostruntime/testdata/reboot-v3-contract.json")
	if err != nil {
		t.Fatal(err)
	}
	var golden struct {
		Registration hostruntime.RecoveryRootRegistration
	}
	if err := json.Unmarshal(raw, &golden); err != nil {
		t.Fatal(err)
	}
	v := inventoryPreview{NodeID: set.NodeID, InstallPlanSHA256: set.InstallPlanSHA256, OldGeneration: golden.Registration.OldGeneration}
	id := func(n int) string { return fmt.Sprintf("%032x", n) }
	sum := func(s string) string { return FileSHA256([]byte(s)) }
	claim := func(n, project int) hostruntime.RecoveryOwnerClaim {
		return hostruntime.RecoveryOwnerClaim{OwnerOperationID: id(n), ProjectID: id(project), MachineID: id(n + 100)}
	}
	ordinary := func(i int) hostruntime.RecoveryOwnerClaim {
		a := set.Owners[i]
		return hostruntime.RecoveryOwnerClaim{OwnerOperationID: a.OwnerOperationID, ProjectID: a.ProjectID, MachineID: a.MachineID}
	}
	src1, fork1, src2, fork2, warm := claim(5, 50), claim(17, 50), claim(19, 51), claim(30, 51), claim(18, 52)
	v.Owners = []hostruntime.RecoveryOwnerClaim{src1, ordinary(0), fork1, warm, src2, ordinary(1), fork2}
	proof := inventoryPairedProofs{Version: 1}
	for i, pair := range [][2]hostruntime.RecoveryOwnerClaim{{src1, fork1}, {src2, fork2}} {
		source, fork := pair[0], pair[1]
		b := hostruntime.RecoverySnapshotBinding{SnapshotID: id(80 + i), SourceMachineID: source.MachineID, ProjectID: source.ProjectID, State: hostruntime.RecoverySnapshotDeleted, DiskMiB: 64, ManifestSHA256: sum(source.MachineID)}
		proof.Snapshots = append(proof.Snapshots, inventorySnapshotProof{Binding: b, CaptureSHA256: sum("capture" + b.SnapshotID), DeleteSHA256: sum("delete" + b.SnapshotID)})
		proof.Restores = append(proof.Restores, hostruntime.RecoveryRestoreBinding{OperationID: fork.OwnerOperationID, SnapshotID: b.SnapshotID, ManifestSHA256: b.ManifestSHA256, CommandSHA256: sum(fork.OwnerOperationID), SpecSHA256: sum(fork.MachineID)})
	}
	idx, ok := pairedIndex(proof, v.Owners)
	journal := []hostruntime.RecoveryOwnerClaim{src1, fork1, src2, fork2}
	if !ok || !slices.Equal(idx.journalOwners(v.Owners), journal) {
		t.Fatal("wrong journal coverage")
	}
	var evidence []inventoryOwnerEvidence
	var records []hostruntime.TeardownTerminal
	for _, o := range v.Owners {
		r := hostruntime.TeardownTerminal{OwnerOperationID: o.OwnerOperationID, HeadOperationID: o.OwnerOperationID, OrdinaryCommandSHA256: sum(o.OwnerOperationID)}
		for _, a := range set.Owners {
			if a.OwnerOperationID == o.OwnerOperationID {
				r.HeadOperationID, r.OrdinaryCommandSHA256 = a.HeadOperationID, a.CommandSHA256
			}
		}
		if o == warm {
			r.HeadOperationID, r.OrdinaryCommandSHA256 = id(90), ""
			r.ProjectID, r.MachineID, r.NodeID, r.GenerationSHA256 = o.ProjectID, o.MachineID, v.NodeID, set.GenerationSHA256
		}
		r.StopSHA256, r.DeleteSHA256 = sum("stop"+r.HeadOperationID), sum("delete"+r.HeadOperationID)
		records = append(records, r)
		evidence = append(evidence, inventoryOwnerEvidence{Owner: o, HeadOperationID: r.HeadOperationID, GenerationSHA256: set.GenerationSHA256, StopSHA256: r.StopSHA256, DeleteSHA256: r.DeleteSHA256})
	}
	slices.Reverse(evidence)
	matches := func(local []hostruntime.TeardownTerminal, observed []hostruntime.RecoveryOwnerClaim) bool {
		return pairedTerminalsMatch(v.NodeID, set.GenerationSHA256, evidence, local) && pairedAssignmentsMatch(v, observed, local, pin.AssignmentsSHA256)
	}
	if !matches(records, journal) {
		t.Fatal("refused complete mixed observation")
	}
	for name, change := range map[string]func([]hostruntime.TeardownTerminal){
		"fork receipts exchanged": func(r []hostruntime.TeardownTerminal) {
			r[2].DeleteSHA256, r[6].DeleteSHA256 = r[6].DeleteSHA256, r[2].DeleteSHA256
		},
		"restart command substituted":  func(r []hostruntime.TeardownTerminal) { r[5].OrdinaryCommandSHA256 = r[1].OrdinaryCommandSHA256 },
		"warm command ambiguity":       func(r []hostruntime.TeardownTerminal) { r[3].OrdinaryCommandSHA256 = r[1].OrdinaryCommandSHA256 },
		"warm project changed":         func(r []hostruntime.TeardownTerminal) { r[3].ProjectID = src1.ProjectID },
		"source and fork out of order": func(r []hostruntime.TeardownTerminal) { r[0], r[2] = r[2], r[0] },
	} {
		t.Run(name, func(t *testing.T) {
			local := slices.Clone(records)
			change(local)
			if matches(local, journal) {
				t.Fatal("accepted changed observation")
			}
		})
	}
	if matches(records, journal[:3]) || matches(records, []hostruntime.RecoveryOwnerClaim{src1, ordinary(0), fork1, src2, fork2}) {
		t.Fatal("accepted changed journal coverage")
	}
}
