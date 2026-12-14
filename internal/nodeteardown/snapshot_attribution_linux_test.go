package nodeteardown

import (
	"strconv"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

func TestSnapshotAttributionNeedsIndependentOwnerAndRoute(t *testing.T) {
	q := hostruntime.RecoveryInventoryRequest{NodeID: "node"}
	q.OldGeneration.ProfileSHA256 = "profile"
	q.OldGeneration.WorkspaceDevice = 1
	q.Root.AllowedParent.Identity.Device = 2
	q.FleetProfile.Kernel.SHA256 = "kernel"
	q.FleetProfile.Initrd = &hostruntime.Artifact{SHA256: "initrd"}
	binding := hostruntime.RecoverySnapshotBinding{ProjectID: "project", SourceMachineID: "machine", SnapshotID: "snapshot", State: hostruntime.RecoverySnapshotDeleted}
	bindings := map[string]hostruntime.RecoverySnapshotBinding{"snapshot": binding}
	for _, tc := range []string{"valid", "project", "machine", "route", "node", "boot", "profile", "kernel", "initrd", "binding", "missing", "changed deletion", "changed inode", "changed device", "old device"} {
		t.Run(tc, func(t *testing.T) {
			c := hostruntime.SnapshotCommand{SourceNodeID: q.NodeID, SourceNodeGenerationSHA256: q.OldGeneration.SHA256(), DiskOwnerOperationID: "owner", SourceStartOperationID: "start", SourceStartCommandSHA256: "command", QualifiedProfileSHA256: "profile", KernelSHA256: "kernel", InitrdSHA256: "initrd"}
			owner := hostruntime.RecoveryOwnerProfile{OwnerOperationID: "owner", MachineID: "machine", ProjectID: "project"}
			route := &hostruntime.RecoveryFleetRoute{Owner: "owner", OperationID: "start", CommandSHA256: "command"}
			b := binding
			switch tc {
			case "project":
				owner.ProjectID = "different"
			case "machine":
				owner.MachineID = "different"
			case "route":
				route.CommandSHA256 = "different"
			case "node":
				c.SourceNodeID = "other"
			case "boot":
				c.SourceNodeGenerationSHA256 = "other"
			case "profile":
				c.QualifiedProfileSHA256 = "other"
			case "kernel":
				c.KernelSHA256 = "other"
			case "initrd":
				c.InitrdSHA256 = ""
			case "binding":
				b.ManifestSHA256 = "other"
			case "missing":
				route = nil
			}
			graph := hostruntime.RecoveryGraph{Owners: []hostruntime.RecoveryOwnerProfile{owner}, Nodes: []hostruntime.RecoveryGraphNode{{Route: route}}}
			history := []hostruntime.DeletedSnapshotEvidence{{Binding: b, Capture: c}}
			for i := range history[0].Records {
				name := strconv.Itoa(i)
				record := hostruntime.DeletedSnapshotRecord{Path: name, SHA256: "digest", Identity: hostruntime.ObjectIdentity{Device: 2, Inode: uint64(10 + i)}}
				history[0].Records[i] = record
				graph.Nodes = append(graph.Nodes, hostruntime.RecoveryGraphNode{Snapshot: &b, Path: name, ContentSHA256: record.SHA256, Identity: record.Identity})
			}
			if tc == "changed deletion" {
				history[0].Records[4].SHA256 = "other"
			}
			if tc == "changed device" {
				history[0].Records[0].Identity.Device++
			}
			if tc == "old device" {
				history[0].Records[0].Identity.Device = 1
				graph.Nodes[1].Identity.Device = 1
			}
			if tc == "changed inode" {
				history[0].Records[0].Identity.Inode++
			}
			if snapshotAttributionMatches(q, graph, bindings, history) != (tc == "valid") {
				t.Fatal("unexpected snapshot ownership decision")
			}
		})
	}
}
