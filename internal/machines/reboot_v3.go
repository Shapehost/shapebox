package machines

// Control-plane side of the version 3 reboot registration contract
// (docs/design/multi-generation-reboot-contract.md §4.3-§4.5, §5.2, §7 step 2):
// the fence v2 and ownership closure v2 data types and the typed refusal
// gates. Nothing writes or accepts them yet. Every reboot path either takes
// its registration as input (RegisterRebootRoot) or loads it through
// loadRebootRegistration before it decodes any command, fence, result or
// collection row, and both refuse version 3 with a typed reason.

import (
	"errors"
	"fmt"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// RebootVersionRefusal is the typed control-plane refusal of a version 3
// registration or graph, or of a version 2 fence or ownership closure. It
// unwraps to the error class the same input was refused with before version
// 3 existed (ErrInvalid for input, ErrConflict for stored rows), so the HTTP
// mapping is unchanged.
type RebootVersionRefusal struct {
	Reason   string
	Artifact string
	class    error
}

func (e *RebootVersionRefusal) Error() string {
	return fmt.Sprintf("reboot %s refused: %s", e.Artifact, e.Reason)
}
func (e *RebootVersionRefusal) Unwrap() error { return e.class }

func rebootVersionRefusal(artifact string, class error) error {
	return &RebootVersionRefusal{Reason: hostruntime.RebootRefusalV3Unsupported, Artifact: artifact, class: class}
}

// rebootV3Refusal is the step 2 gate on a registration and its graph.
func rebootV3Refusal(in RebootRegistration, class error) error {
	var v *hostruntime.RebootVersionRefusal
	if errors.As(hostruntime.RebootV3Refusal(in.Registration, in.Graph), &v) {
		return rebootVersionRefusal(v.Artifact, class)
	}
	return nil
}

// rebootStoredV3Refusal is the step 2 gate of loadRebootRegistration: a
// stored version 3 registration or graph, or a version 2 ownership closure.
func rebootStoredV3Refusal(in RebootRegistration, closure RebootOwnershipClosure) error {
	if e := rebootV3Refusal(in, ErrConflict); e != nil {
		return e
	}
	if closure.version2() {
		return rebootVersionRefusal("ownership_closure", ErrConflict)
	}
	return nil
}

// Fence hash domains. Version 1 fences keep the v1 domain and bytes. The v2
// domain is reserved for fence v2 (design §5.2); nothing hashes under it while
// the step 2 gate in rebootFenceHash holds.
const (
	rebootFenceDomainV1 = "agents-cloud-reboot-fence-v1"
	rebootFenceDomainV2 = "agents-cloud-reboot-fence-v2"
)

// RebootLineageIncarnation is one incarnation of an owner lineage.
type RebootLineageIncarnation struct {
	OperationID      string `json:"operation_id"`
	GenerationSHA256 string `json:"generation_sha256"`
}

// RebootOwnerLineage is a graph owner's incarnations on the node, in
// generation order (design §4.3). Closure v2 and fence v2 record it so that
// retirement and collection compare the exact lineage, not a recomputation.
type RebootOwnerLineage struct {
	OwnerOperationID string                     `json:"owner_operation_id"`
	MachineID        string                     `json:"machine_id"`
	Incarnations     []RebootLineageIncarnation `json:"incarnations"`
}

// Transition classes of design §4.4. Every other state is refused.
const (
	RebootTransitionCollected   = "collected"
	RebootTransitionCleaned     = "cleaned"
	RebootTransitionUndelivered = "undelivered"
)

// RebootTransitionClosure is one transition attempt of a graph owner,
// classified from control-plane rows only (design §4.4).
type RebootTransitionClosure struct {
	MachineID              string `json:"machine_id"`
	ResumeOperationID      string `json:"resume_operation_id"`
	CheckpointID           string `json:"checkpoint_id"`
	Class                  string `json:"class"`
	SourceGenerationSHA256 string `json:"source_generation_sha256"`
	TargetGenerationSHA256 string `json:"target_generation_sha256"`
	CommandSHA256          string `json:"command_sha256"`
}

// RebootCleanedTransitionClosure is a graph owner deleted by an accepted
// transition cleanup: storage only, never retired (design §3 G2).
type RebootCleanedTransitionClosure struct {
	MachineID string                                     `json:"machine_id"`
	ProjectID string                                     `json:"project_id"`
	NodeID    string                                     `json:"node_id"`
	Binding   hostruntime.RebootCleanedTransitionBinding `json:"binding"`
}

// RebootUndeliveredBinding is a fence v2 binding of an admitted, never
// execution-authorized transition attempt the fence closes unrun (§4.5).
type RebootUndeliveredBinding struct {
	ResumeOperationID string `json:"resume_operation_id"`
	CheckpointID      string `json:"checkpoint_id"`
	CommandSHA256     string `json:"command_sha256"`
}

// version2 reports any closure v2 spelling: the version or a v2-only field.
func (c RebootOwnershipClosure) version2() bool {
	return c.Version == 2 || c.OldGenerationsSHA256 != "" || c.Lineages != nil || c.Transitions != nil || c.CleanedTransitions != nil
}

// version2 reports any fence v2 spelling: the version or a v2-only field.
func (f RebootFence) version2() bool {
	return f.Version == 2 || f.OldGenerationsSHA256 != "" || f.Lineages != nil || f.UndeliveredTransitions != nil
}
