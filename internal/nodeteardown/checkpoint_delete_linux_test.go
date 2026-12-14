//go:build linux

package nodeteardown

import (
	"os"
	"path"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

func checkpointDeleteFixture(t *testing.T, f *fixture) (hostruntime.CheckpointCleanupResult, hostruntime.RecoveryGraph) {
	t.Helper()
	c := hostruntime.CheckpointCleanupCommand{
		Version: 1, OperationID: dvDelete, MachineID: strings.Repeat("1", 32),
		NodeID: fxNodeID, NodeGenerationSHA256: strings.Repeat("2", 64),
		StartOperationID: dvOwner, StartCommandSHA256: dvCommand,
		DiskOwnerOperationID: dvOwner, ProfileSHA256: dvProfile,
		Checkpoints: []hostruntime.CheckpointPin{{CheckpointID: dvCapture, ManifestSHA256: strings.Repeat("3", 64)}},
	}
	deleted := dvReceipt(dvOwner)
	r := hostruntime.CheckpointCleanupResult{Version: 1, Command: c, Deleted: deleted, CompletedAt: deleted.DeletedAt, ArtifactsRemoved: true}
	if !r.ValidFor(c) {
		t.Fatal("invalid checkpoint cleanup fixture")
	}
	intent := hostruntime.RebootCheckpointDeletedOwnerRecordPath(dvOwner, "intent.json")
	completed := hostruntime.RebootCheckpointDeletedOwnerRecordPath(dvOwner, "completed.json")
	for _, dir := range []string{laneWS, laneWS + "/fleet", laneWS + "/fleet/" + dvOwner, laneWS + "/" + path.Dir(intent)} {
		f.mkdir(dir, 0700, 0, 0)
	}
	command, result := dvJSON(t, c), dvJSON(t, r)
	f.write(laneWS+"/"+intent, command, 0600, 0, 0)
	f.write(laneWS+"/"+completed, result, 0600, 0, 0)
	return r, hostruntime.RecoveryGraph{Nodes: []hostruntime.RecoveryGraphNode{
		{Path: intent, OwnerOperationID: dvOwner, Kind: "intent", ContentSHA256: sha(command)},
		{Path: completed, OwnerOperationID: dvOwner, Kind: "result", ContentSHA256: sha(result)},
	}}
}

func TestCheckpointDeletePairedOwnerReceipts(t *testing.T) {
	f := newFixture(t, fixtureOptions{workspace: true})
	_, graph := checkpointDeleteFixture(t, f)
	fs, err := openFS(f.root, f.env.RootUID)
	if err != nil {
		t.Fatal(err)
	}
	defer fs.close()
	p := planner{env: f.env, fs: fs, workload: WorkloadTeardownCompleted}
	proofs, ok := p.pairedOwnerReceipts(laneWS, []string{dvOwner})
	if !ok || len(proofs) != 1 || !checkpointDeletesMatch(proofs, graph) {
		t.Fatalf("matching checkpoint deletion refused: %+v %+v", proofs, p.unattributed)
	}
	intent, result := graph.Nodes[0], graph.Nodes[1]
	for _, tc := range []string{"missing intent", "missing result", "changed intent", "changed result", "wrong kind", "wrong owner", "wrong path"} {
		t.Run(tc, func(t *testing.T) {
			nodes := []hostruntime.RecoveryGraphNode{intent, result}
			switch tc {
			case "missing intent":
				nodes = nodes[1:]
			case "missing result":
				nodes = nodes[:1]
			case "changed intent":
				nodes[0].ContentSHA256 = dvCommand
			case "changed result":
				nodes[1].ContentSHA256 = dvCommand
			case "wrong kind":
				nodes[1].Kind = "intent"
			case "wrong owner":
				nodes[0].OwnerOperationID = dvQualA
			case "wrong path":
				nodes[1].Path = hostruntime.RebootCheckpointDeletedOwnerRecordPath(dvQualA, "completed.json")
			}
			if checkpointDeletesMatch(proofs, hostruntime.RecoveryGraph{Nodes: nodes}) {
				t.Fatal("accepted mismatched graph")
			}
		})
	}

	// A second, undeleted owner needs an explicit loss decision. That
	// decision must still bind the first owner's observed cleanup records.
	other := laneWS + "/fleet/" + dvQualA
	f.mkdir(other, 0700, 0, 0)
	owners := []string{dvOwner, dvQualA}
	if _, ok := p.pairedOwnerReceipts(laneWS, owners); ok || !hasUnattributed(Plan{Unattributed: p.unattributed}, other, ReasonOwnerNotDeleted) {
		t.Fatalf("missing delete not attributed to second owner: %+v", p.unattributed)
	}
	p = planner{env: f.env, fs: fs, workload: WorkloadTeardownAcceptedLoss}
	proofs, ok = p.pairedOwnerReceipts(laneWS, owners)
	if !ok || len(p.unattributed) != 0 || len(proofs) != 1 || !checkpointDeletesMatch(proofs, graph) || checkpointDeletesMatch(proofs, hostruntime.RecoveryGraph{}) {
		t.Fatalf("incorrect accepted-loss evidence: %+v %+v", proofs, p.unattributed)
	}
}

func TestCheckpointDeleteInvalidLocalRecords(t *testing.T) {
	for _, tc := range []string{"missing result", "changed intent", "wrong owner", "incomplete cleanup", "symlink", "hard link"} {
		t.Run(tc, func(t *testing.T) {
			f := newFixture(t, fixtureOptions{workspace: true})
			r, graph := checkpointDeleteFixture(t, f)
			intent, result := laneWS+"/"+graph.Nodes[0].Path, laneWS+"/"+graph.Nodes[1].Path
			switch tc {
			case "missing result":
				if err := os.Remove(f.host(result)); err != nil {
					t.Fatal(err)
				}
			case "changed intent":
				f.write(intent, append(dvJSON(t, r.Command), '\n'), 0600, 0, 0)
			case "wrong owner":
				r.Command.DiskOwnerOperationID = dvQualA
				f.write(intent, dvJSON(t, r.Command), 0600, 0, 0)
				f.write(result, dvJSON(t, r), 0600, 0, 0)
			case "incomplete cleanup":
				r.ArtifactsRemoved = false
				f.write(result, dvJSON(t, r), 0600, 0, 0)
			case "symlink":
				if err := os.Rename(f.host(result), f.host("/target")); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(f.host("/target"), f.host(result)); err != nil {
					t.Fatal(err)
				}
			case "hard link":
				if err := os.Link(f.host(intent), f.host("/alias")); err != nil {
					t.Fatal(err)
				}
			}
			fs, err := openFS(f.root, f.env.RootUID)
			if err != nil {
				t.Fatal(err)
			}
			defer fs.close()
			p := planner{env: f.env, fs: fs, workload: WorkloadTeardownCompleted}
			if proofs, ok := p.pairedOwnerReceipts(laneWS, []string{dvOwner}); ok || len(proofs) != 0 || !hasUnattributed(Plan{Unattributed: p.unattributed}, laneWS+"/fleet/"+dvOwner, ReasonOwnerNotDeleted) {
				t.Fatalf("invalid cleanup not refused: %+v %+v", proofs, p.unattributed)
			}
		})
	}
}

func TestCheckpointDeleteDrainOnly(t *testing.T) {
	f := newApplyFixture(t, applyOptions{workspace: true})
	checkpointDeleteFixture(t, f.fixture)
	if p := dvBuild(f, WorkloadTeardownCompleted); p.Applicable || !hasUnattributed(p, laneWS+"/fleet/"+dvOwner, ReasonOwnerNotDeleted) {
		t.Fatalf("drain alone credited a checkpoint delete: %+v", p.Unattributed)
	}
	dvAssertRetained(t, dvBuild(f, WorkloadTeardownAcceptedLoss), "completed deletes 0, loss accepted 1")
	f.mkdir(laneWS+"/paired-snapshots", 0700, 0, 0)
	for _, workload := range []string{WorkloadTeardownCompleted, WorkloadTeardownAcceptedLoss} {
		if p := dvBuild(f, workload); p.Applicable || !hasUnattributed(p, laneWS+"/paired-snapshots", ReasonInventoryRequired) {
			t.Fatalf("%s bypassed required paired inventory: %+v", workload, p.Unattributed)
		}
	}
}
