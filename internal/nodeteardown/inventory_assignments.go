package nodeteardown

import (
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/teardownproof"
)

// This digest must come from an independent authenticated assignment ledger.
// A plain create command omits the project. Neither its hash nor the signed
// teardown export can establish the project that owned the machine.
type inventoryAssignments = teardownproof.Assignments
type inventoryAssignment = teardownproof.Assignment

// Scope, journal observations and terminal records are independently checked
// and ordered by owner. A warm manifest or a verified capture/fork already
// establishes identity. Require an exact external pin for the remainder.
func pairedAssignmentsMatch(v inventoryPreview, journal []hostruntime.RecoveryOwnerClaim, records []hostruntime.TeardownTerminal, pin string) bool {
	if len(v.Owners) == 0 || len(v.Owners) != len(records) {
		return false
	}
	set := inventoryAssignments{Kind: teardownproof.AssignmentsKind,
		NodeID: v.NodeID, InstallPlanSHA256: v.InstallPlanSHA256, GenerationSHA256: v.OldGeneration.SHA256()}
	for i, owner := range v.Owners {
		r := records[i]
		if owner.OwnerOperationID != r.OwnerOperationID || i > 0 && records[i-1].OwnerOperationID >= r.OwnerOperationID {
			return false
		}
		if len(journal) > 0 && journal[0] == owner {
			journal = journal[1:]
			continue
		}
		if r.ProjectID != "" {
			if r.OrdinaryCommandSHA256 != "" || r.ProjectID != owner.ProjectID || r.MachineID != owner.MachineID ||
				r.NodeID != v.NodeID || r.GenerationSHA256 != set.GenerationSHA256 {
				return false
			}
			continue
		}
		if !hexDigest.MatchString(r.OrdinaryCommandSHA256) {
			return false
		}
		set.Owners = append(set.Owners, inventoryAssignment{
			OwnerOperationID: r.OwnerOperationID, ProjectID: owner.ProjectID, MachineID: owner.MachineID,
			HeadOperationID: r.HeadOperationID, CommandSHA256: r.OrdinaryCommandSHA256,
		})
	}
	if len(journal) != 0 {
		return false
	}
	if len(set.Owners) == 0 {
		return pin == ""
	}
	return pin != "" && set.SHA256() == pin
}
