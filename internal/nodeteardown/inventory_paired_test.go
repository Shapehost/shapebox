package nodeteardown

import (
	"slices"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

func TestPairedOwnerResultsMatchLockedGraph(t *testing.T) {
	for _, kind := range []string{"ordinary", "restart", "warm"} {
		t.Run(kind, func(t *testing.T) {
			owner, head := strings.Repeat("a", 32), strings.Repeat("b", 32)
			if kind == "ordinary" {
				head = owner
			}
			e := inventoryOwnerEvidence{
				Owner: hostruntime.RecoveryOwnerClaim{OwnerOperationID: owner}, HeadOperationID: head,
				StopSHA256: FileSHA256([]byte("stopped")), DeleteSHA256: FileSHA256([]byte("deleted")),
			}
			stop := "fleet/" + owner + "/persistent/" + head + ".stopped.json"
			deletion := "fleet/" + owner + "/persistent-deletions/" + head + ".receipt.json"
			other := "fleet/" + owner + "/checkpoint-deletions/completed.json"
			if kind == "warm" {
				stop = "fleet/" + owner + "/persistent-checkpoints/" + head + ".checkpoint-stopped.json"
				deletion, other = other, deletion
			}
			for _, bad := range []string{"valid", "swapped digests", "other head", "other project", "other machine", "wrong owner", "wrong kind", "missing stop", "missing delete", "ambiguous delete", "duplicate"} {
				t.Run(bad, func(t *testing.T) {
					nodes := []hostruntime.RecoveryGraphNode{
						{Kind: "result", OwnerOperationID: owner, Path: stop, ContentSHA256: e.StopSHA256},
						{Kind: "result", OwnerOperationID: owner, Path: deletion, ContentSHA256: e.DeleteSHA256},
					}
					proof := e
					switch bad {
					case "swapped digests":
						proof.StopSHA256, proof.DeleteSHA256 = e.DeleteSHA256, e.StopSHA256
					case "other project":
						proof.Owner.ProjectID = strings.Repeat("e", 32)
					case "other machine":
						proof.Owner.MachineID = strings.Repeat("f", 32)
					case "other head":
						proof.HeadOperationID = strings.Repeat("c", 32)
					case "wrong owner":
						nodes[0].OwnerOperationID = strings.Repeat("d", 32)
					case "wrong kind":
						nodes[1].Kind = "intent"
					case "missing stop":
						nodes = nodes[1:]
					case "missing delete":
						nodes = nodes[:1]
					case "ambiguous delete":
						nodes = append(nodes, nodes[1])
						nodes[2].Path = other
					case "duplicate":
						nodes = append(nodes, nodes[1])
					}
					g := hostruntime.RecoveryGraph{Owners: []hostruntime.RecoveryOwnerProfile{{OwnerOperationID: owner}}, Nodes: nodes}
					if pairedOwnerResultsMatch([]inventoryOwnerEvidence{proof}, g) != (bad == "valid") {
						t.Fatal("unexpected locked projection comparison")
					}
				})
			}
		})
	}
}

func TestPairedJournalOwnerScope(t *testing.T) {
	// A restored disk may itself supply another snapshot. The journal
	// covers that owner once and cannot speak for an unrelated warm resume.
	source := hostruntime.RecoveryOwnerClaim{OwnerOperationID: "a", MachineID: "m1", ProjectID: "p1"}
	warm := hostruntime.RecoveryOwnerClaim{OwnerOperationID: "b", MachineID: "m2", ProjectID: "p2"}
	fork := hostruntime.RecoveryOwnerClaim{OwnerOperationID: "c", MachineID: "m3", ProjectID: "p1"}
	child := hostruntime.RecoveryOwnerClaim{OwnerOperationID: "d", MachineID: "m4", ProjectID: "p1"}
	index := inventoryPairedIndex{
		snapshots: map[string]inventorySnapshotProof{
			"s1": {Binding: hostruntime.RecoverySnapshotBinding{SourceMachineID: source.MachineID}},
			"s2": {Binding: hostruntime.RecoverySnapshotBinding{SourceMachineID: source.MachineID}},
			"s3": {Binding: hostruntime.RecoverySnapshotBinding{SourceMachineID: fork.MachineID}},
		},
		restores: map[string]hostruntime.RecoveryRestoreBinding{
			fork.OwnerOperationID:  {SnapshotID: "s1"},
			child.OwnerOperationID: {SnapshotID: "s3"},
		},
	}
	owners := []hostruntime.RecoveryOwnerClaim{source, warm, fork, child}
	got := index.journalOwners(owners)
	if !slices.Equal(got, []hostruntime.RecoveryOwnerClaim{source, fork, child}) {
		t.Fatalf("unexpected journal owners: %v", got)
	}
	got[0].ProjectID = "changed"
	if owners[0] != source {
		t.Fatal("reader changed the authenticated owner list")
	}
}

func TestPairedTerminalsMatch(t *testing.T) {
	ordinary := inventoryOwnerEvidence{Owner: hostruntime.RecoveryOwnerClaim{OwnerOperationID: "original", ProjectID: "alpha", MachineID: "one"}, HeadOperationID: "restart", GenerationSHA256: "generation", StopSHA256: "stop1", DeleteSHA256: "delete1"}
	warm := inventoryOwnerEvidence{Owner: hostruntime.RecoveryOwnerClaim{OwnerOperationID: "warm", ProjectID: "beta", MachineID: "two"}, HeadOperationID: "resume", GenerationSHA256: "generation", StopSHA256: "stop2", DeleteSHA256: "delete2"}
	owners := []inventoryOwnerEvidence{warm, ordinary}
	a := hostruntime.TeardownTerminal{OwnerOperationID: "original", HeadOperationID: "restart", StopSHA256: "stop1", DeleteSHA256: "delete1"}
	b := hostruntime.TeardownTerminal{OwnerOperationID: "warm", HeadOperationID: "resume", StopSHA256: "stop2", DeleteSHA256: "delete2", ProjectID: "beta", MachineID: "two", NodeID: "node", GenerationSHA256: "generation"}
	check := func(records ...hostruntime.TeardownTerminal) bool {
		return pairedTerminalsMatch("node", "generation", owners, records)
	}
	if !check(a, b) || check(a) || check(a, a) || check(a, b, b) {
		t.Fatal("wrong terminal coverage")
	}
	for name, mutate := range map[string]func(*hostruntime.TeardownTerminal){
		"head":       func(x *hostruntime.TeardownTerminal) { x.HeadOperationID = x.OwnerOperationID },
		"project":    func(x *hostruntime.TeardownTerminal) { x.ProjectID = "alpha" },
		"machine":    func(x *hostruntime.TeardownTerminal) { x.MachineID = "one" },
		"generation": func(x *hostruntime.TeardownTerminal) { x.GenerationSHA256 = "other" },
		"node":       func(x *hostruntime.TeardownTerminal) { x.NodeID = "other" },
		"stop":       func(x *hostruntime.TeardownTerminal) { x.StopSHA256 = a.StopSHA256 },
		"cleanup":    func(x *hostruntime.TeardownTerminal) { x.DeleteSHA256 = a.DeleteSHA256 },
	} {
		t.Run(name, func(t *testing.T) {
			other := b
			mutate(&other)
			if check(a, other) {
				t.Fatal("foreign terminal accepted")
			}
		})
	}
}
