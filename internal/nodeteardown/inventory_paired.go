package nodeteardown

import (
	"maps"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/teardownproof"
)

type inventoryPairedProofs = teardownproof.Paired
type inventorySnapshotProof = teardownproof.Snapshot

type inventoryPairedReader func(inventoryPreview, []hostruntime.RecoveryOwnerClaim, inventoryQualification, string) (inventoryPairedIndex, bool)

type inventoryPairedIndex struct {
	snapshots map[string]inventorySnapshotProof
	restores  map[string]hostruntime.RecoveryRestoreBinding
}

func (i inventoryPairedIndex) matches(other inventoryPairedIndex) bool {
	return maps.Equal(i.snapshots, other.snapshots) && maps.Equal(i.restores, other.restores)
}

func pairedIndex(p inventoryPairedProofs, owners []hostruntime.RecoveryOwnerClaim) (inventoryPairedIndex, bool) {
	snapshots, restores, ok := p.Index(owners)
	return inventoryPairedIndex{snapshots, restores}, ok
}

// journalOwners selects just the sources and local forks from authenticated,
// unique, operation-sorted owners. Other machines in the same signed export
// require their own independent evidence. A source may have multiple captures.
func (i inventoryPairedIndex) journalOwners(owners []hostruntime.RecoveryOwnerClaim) []hostruntime.RecoveryOwnerClaim {
	sources := make(map[string]bool, len(i.snapshots))
	for _, s := range i.snapshots {
		sources[s.Binding.SourceMachineID] = true
	}
	var out []hostruntime.RecoveryOwnerClaim
	for _, owner := range owners {
		if _, fork := i.restores[owner.OwnerOperationID]; fork || sources[owner.MachineID] {
			out = append(out, owner)
		}
	}
	return out
}

// The reviewed planner decision must be the exact record independently
// checked by verifyInventoryPreview. A second valid decision for the same
// node and workload can differ in reviewer, reason or reference.
func pairedDecisionMatches(cp CP, local inventoryObservation) bool {
	return cp.Binding == BindingDecisionRecord && cp.Verification == VerificationCPUnverified &&
		cp.Use == UseLabDrill && cp.Enrollment == EnrollmentEnrolled && cp.NodeID == local.NodeID &&
		cp.DecisionSHA256 == FileSHA256(local.Decision)
}

// Compare independently observed terminal receipt bytes to the validated
// locked graph. Ordinary deletes name the head in both paths. A checkpoint
// completion names the owner, and teardownWarmStop binds its one stopped
// resume to the head during inspection.
func pairedOwnerResultsMatch(owners []inventoryOwnerEvidence, graph hostruntime.RecoveryGraph) bool {
	if len(owners) == 0 || len(owners) != len(graph.Owners) {
		return false
	}
	claims := make(map[string]hostruntime.RecoveryOwnerClaim, len(graph.Owners))
	for _, o := range graph.Owners {
		claims[o.OwnerOperationID] = hostruntime.RecoveryOwnerClaim{OwnerOperationID: o.OwnerOperationID, ProjectID: o.ProjectID, MachineID: o.MachineID}
	}
	results := make(map[string]int)
	for i, n := range graph.Nodes {
		if n.Kind == "result" {
			if _, duplicate := results[n.Path]; duplicate {
				return false
			}
			results[n.Path] = i
		}
	}
	for _, e := range owners {
		owner, head := e.Owner.OwnerOperationID, e.HeadOperationID
		if claim, ok := claims[owner]; !ok || claim != e.Owner {
			return false
		}
		delete(claims, owner)
		match := func(path, digest string) bool {
			i, ok := results[path]
			return ok && graph.Nodes[i].OwnerOperationID == owner && graph.Nodes[i].ContentSHA256 == digest
		}
		ordinary := hostruntime.RebootDeletedOwnerRecordPath(owner, head, "receipt")
		checkpoint := hostruntime.RebootCheckpointDeletedOwnerRecordPath(owner, "completed.json")
		_, hasOrdinary := results[ordinary]
		_, hasCheckpoint := results[checkpoint]
		if hasOrdinary == hasCheckpoint {
			return false
		}
		stop := "fleet/" + owner + "/persistent/" + head + ".stopped.json"
		deletion := ordinary
		if hasCheckpoint {
			stop = "fleet/" + owner + "/persistent-checkpoints/" + head + ".checkpoint-stopped.json"
			deletion = checkpoint
		}
		if !match(stop, e.StopSHA256) || !match(deletion, e.DeleteSHA256) {
			return false
		}
	}
	return true
}

// Compare heads and both digests before graph construction. A checkpoint
// manifest independently identifies the project and machine as well. Plain
// deletion records do not, so retain the separate journal and local claims.
func pairedTerminalsMatch(node, generation string, owners []inventoryOwnerEvidence, records []hostruntime.TeardownTerminal) bool {
	if len(owners) == 0 || len(owners) != len(records) {
		return false
	}
	expected := make(map[string]inventoryOwnerEvidence, len(owners))
	for _, e := range owners {
		expected[e.Owner.OwnerOperationID] = e
	}
	for _, r := range records {
		e, found := expected[r.OwnerOperationID]
		if !found || r.HeadOperationID != e.HeadOperationID || r.StopSHA256 != e.StopSHA256 ||
			r.DeleteSHA256 != e.DeleteSHA256 || generation != e.GenerationSHA256 {
			return false
		}
		if r.ProjectID != "" || r.MachineID != "" || r.NodeID != "" || r.GenerationSHA256 != "" {
			if r.ProjectID != e.Owner.ProjectID || r.MachineID != e.Owner.MachineID || r.NodeID != node || r.GenerationSHA256 != generation {
				return false
			}
		}
		delete(expected, r.OwnerOperationID)
	}
	return len(expected) == 0
}
