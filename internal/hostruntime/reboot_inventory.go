package hostruntime

import "context"

// RecoveryOwnerClaim must come from the original authenticated control-plane
// records. Inspection checks consistency; it does not authenticate these inputs.
type RecoveryOwnerClaim struct {
	OwnerOperationID string `json:"owner_operation_id"`
	ProjectID        string `json:"project_id"`
	MachineID        string `json:"machine_id"`
}
type RecoveryInventoryRequest struct {
	NodeID        string
	Root          RecoveryRootDescriptor
	FleetProfile  Profile
	FleetLimits   FleetLimits
	OldGeneration HostGeneration
	Owners        []RecoveryOwnerClaim
}

// InspectRecoveryInventory never creates a manager, journal, or directory. A
// successful graph is a read-only observation, not retirement or collection.
func InspectRecoveryInventory(ctx context.Context, request RecoveryInventoryRequest) (RecoveryGraph, error) {
	return inspectRecoveryInventory(ctx, request)
}
