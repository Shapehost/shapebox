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

// RecoveryRefusalTransitionHistory is the typed refusal for any checkpoint
// execution-environment transition history in a retained root.
//
// Every transition record binds two node generations: the source manifest's
// generation and a target generation that ResumeTransitionProof requires to
// differ from it, and control-plane admission records the attempt as a machine
// incarnation on that target generation. A reboot registration binds exactly
// one old generation. The inventory requires every suspend of an owner to name
// it, and validateRebootOwnership requires every incarnation of every graph
// owner to be on it and forbids omitting a held owner. No transition family or
// phase can therefore be bound exactly to a single-generation registration,
// whatever its lifecycle phase: launched, terminal, disposed, ambiguous,
// collected or cleaned. The root stays held and unregistered (fail closed)
// until a reviewed multi-generation reboot contract exists.
const RecoveryRefusalTransitionHistory = "transition_history_cross_generation"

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
	// OldGenerations and UndeliveredTransitions are the version 3 request
	// fields (design §4.6): the old-boot generation set and the control
	// plane's undelivered-attempt claims. Versions 0-2 never carry them.
	OldGenerations         []HostGeneration                `json:",omitempty"`
	UndeliveredTransitions []RecoveryUndeliveredTransition `json:",omitempty"`
}

// InspectRecoveryInventory never creates a manager, journal, or directory. A
// successful graph is a read-only observation, not retirement or collection.
func InspectRecoveryInventory(ctx context.Context, request RecoveryInventoryRequest) (RecoveryGraph, error) {
	return inspectRecoveryInventory(ctx, request)
}
