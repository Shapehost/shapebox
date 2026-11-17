package hostruntime

import "context"

// RecoveryInventoryRefusal identifies a validated relative inventory location.
// It conveys no authorization and contains no journal contents.
type RecoveryInventoryRefusal struct {
	Reason string
	Path   string
}

func (e *RecoveryInventoryRefusal) Error() string { return "retained inventory " + e.Reason }
func (e *RecoveryInventoryRefusal) Unwrap() error { return ErrRecoveryRequired }

// RecoveryOwnerClaim must come from the original authenticated control-plane
// records. Inspection checks consistency; it does not authenticate these inputs.
type RecoveryOwnerClaim struct {
	OwnerOperationID string `json:"owner_operation_id"`
	ProjectID        string `json:"project_id"`
	MachineID        string `json:"machine_id"`
}
type RecoveryInventoryRequest struct {
	Version                 int    `json:",omitempty"`
	GenerationWorkspaceRole string `json:",omitempty"`
	NodeID                  string
	Root                    RecoveryRootDescriptor
	FleetProfile            Profile
	FleetLimits             FleetLimits
	OldGeneration           HostGeneration
	Owners                  []RecoveryOwnerClaim
}

// InspectRecoveryInventory never creates a manager, journal, or directory. A
// successful graph is a read-only observation, not retirement or collection.
func InspectRecoveryInventory(ctx context.Context, request RecoveryInventoryRequest) (RecoveryGraph, error) {
	return inspectRecoveryInventory(ctx, request)
}
