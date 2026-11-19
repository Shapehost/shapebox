package hostruntime

// Version 3 of the reboot registration contract: the old-boot generation set
// (docs/design/multi-generation-reboot-contract.md §4.1, §4.6, §5.2, §7 step 2).
//
// This file adds the data types, the pure set-validity rule and the typed
// refusal only. Nothing accepts version 3: every DTO validity method, the
// strict graph decoder, the inventory and every recovery executor refuses it
// (the step 2 gates). Steps 3 and later lift the gates one by one, after the
// human security review of the design's open questions Q1-Q11.

import (
	"fmt"
	"reflect"
)

const (
	// RebootRegistrationVersion3 is the qualification-lane registration that
	// binds the complete old-boot generation set.
	RebootRegistrationVersion3 = 3
	// MinRebootGenerationSet: a one-member set is version 2's only spelling.
	MinRebootGenerationSet = 2
	// MaxRebootGenerationSet is the proposed Q3 bound.
	MaxRebootGenerationSet = 4

	// RebootRefusalV3Unsupported is the typed refusal of every version 3
	// registration, graph, inventory request, retirement and collection path
	// (and of the control plane's version 2 fence and ownership closure),
	// while the step 2 gates are in force.
	RebootRefusalV3Unsupported = "reboot_registration_v3_unsupported"
)

// Set-validity refusal reasons (design §4.1 rules 1-4 and the size bound).
const (
	RebootGenerationSetSize      = "generation_set_size"
	RebootGenerationSetMember    = "generation_set_member_invalid"
	RebootGenerationSetOrder     = "generation_set_not_canonical"
	RebootGenerationSetAnchor    = "generation_set_missing_anchor"
	RebootGenerationSetDivergent = "generation_set_divergent"
	RebootGenerationSetHelper    = "generation_set_repeated_helper"
	RebootGenerationSetLane      = "generation_set_lane_unbound"
)

// RebootVersionRefusal is the typed refusal of a version 3 reboot artifact.
// It unwraps to ErrInvalid, the class every such input was refused with
// before version 3 existed, so callers' error handling is unchanged.
type RebootVersionRefusal struct {
	Reason   string
	Artifact string
}

func (e *RebootVersionRefusal) Error() string {
	return fmt.Sprintf("reboot %s refused: %s", e.Artifact, e.Reason)
}
func (e *RebootVersionRefusal) Unwrap() error { return ErrInvalid }

func rebootV3Refusal(artifact string) error {
	return &RebootVersionRefusal{Reason: RebootRefusalV3Unsupported, Artifact: artifact}
}

// RebootV3Refusal reports the typed step 2 refusal for a registration or
// graph that names version 3. Version 1 and 2 artifacts return nil and are
// validated exactly as before.
func RebootV3Refusal(r RecoveryRootRegistration, g RecoveryGraph) error {
	if r.Version == RebootRegistrationVersion3 {
		return rebootV3Refusal("registration")
	}
	if g.Version == RebootRegistrationVersion3 {
		return rebootV3Refusal("graph")
	}
	return nil
}

// RebootRetirementV3Refusal is the typed step 2 refusal of a retirement
// execution (command, registration or graph) that names version 3.
func RebootRetirementV3Refusal(c RebootRetirementCommand, g RecoveryGraph) error {
	if c.Version == RebootRegistrationVersion3 {
		return rebootV3Refusal("retirement_command")
	}
	return RebootV3Refusal(c.Registration, g)
}

// RebootCollectionV3Refusal is the typed step 2 refusal of a collection
// execution (command, registration or graph) that names version 3.
func RebootCollectionV3Refusal(c RebootCollectionCommand, g RecoveryGraph) error {
	if c.Version == RebootRegistrationVersion3 {
		return rebootV3Refusal("collection_command")
	}
	return RebootV3Refusal(c.Registration, g)
}

// v3Refusal is the typed step 2 refusal of a version 3 inventory request.
func (q RecoveryInventoryRequest) v3Refusal() error {
	if q.Version == RebootRegistrationVersion3 {
		return rebootV3Refusal("inventory_request")
	}
	return nil
}

// RebootGenerationSetSHA256 is the scope digest of a canonical generation
// set, in a domain of its own. It is "" for a set that is not canonical. It
// never equals a single generation's digest, so no version 3 scope can match
// a version 1 or 2 OldGenerationSHA256.
func RebootGenerationSetSHA256(set []HostGeneration) string {
	if len(set) < MinRebootGenerationSet || len(set) > MaxRebootGenerationSet || !rebootGenerationSetCanonical(set) {
		return ""
	}
	return rebootHash("generation-set", set)
}

func rebootGenerationSetCanonical(set []HostGeneration) bool {
	last := ""
	for _, g := range set {
		h := g.hash()
		if h <= last {
			return false
		}
		last = h
	}
	return true
}

// rebootGenerationComparable clears exactly the fields that
// ValidateCheckpointTransitionDiff clears with AllowCgroupRecreation=true:
// the helper digest, the delegated cgroup identity, the artifacts' helper and
// the envelope's node executable. Everything else must be equal across a set.
func rebootGenerationComparable(g HostGeneration) HostGeneration {
	g.HelperSHA256 = ""
	g.CgroupDevice, g.CgroupInode = 0, 0
	if g.Artifacts != nil {
		a := *g.Artifacts
		a.Helper = ""
		g.Artifacts = &a
	}
	if g.ResourceEnvelope != nil {
		r := *g.ResourceEnvelope
		r.NodeExecutableSHA256 = ""
		g.ResourceEnvelope = &r
	}
	return g
}

// rebootGenerationSetRefusal is the pure set-validity rule of design §4.1.
// It returns "" for a valid set. The lane binding (rule 2) needs the fleet
// profile and lane directory, so the graph checks it separately
// (rebootGraphGenerationSetRefusal). The Q6 cgroup tightening is a CP rule.
func rebootGenerationSetRefusal(anchor HostGeneration, set []HostGeneration) string {
	if len(set) < MinRebootGenerationSet || len(set) > MaxRebootGenerationSet {
		return RebootGenerationSetSize
	}
	for _, g := range set {
		if !rebootGenerationValid(g) {
			return RebootGenerationSetMember
		}
	}
	if !rebootGenerationSetCanonical(set) {
		return RebootGenerationSetOrder
	}
	anchorHash, found := anchor.hash(), false
	for _, g := range set {
		found = found || g.hash() == anchorHash
	}
	if !found {
		return RebootGenerationSetAnchor
	}
	want := rebootGenerationComparable(anchor)
	helpers := map[string]bool{}
	for _, g := range set {
		if !reflect.DeepEqual(rebootGenerationComparable(g), want) {
			return RebootGenerationSetDivergent
		}
		if helpers[g.HelperSHA256] {
			return RebootGenerationSetHelper
		}
		helpers[g.HelperSHA256] = true
	}
	return ""
}

// rebootGraphGenerationSetRefusal adds rule 2: every member binds the same
// qualified lane of the graph's fleet profile, each with its own helper.
func rebootGraphGenerationSetRefusal(base Profile, set []HostGeneration, lane RecoveryRootComponent) string {
	if len(set) == 0 {
		return RebootGenerationSetSize
	}
	if reason := rebootGenerationSetRefusal(set[0], set); reason != "" {
		return reason
	}
	for _, g := range set {
		if !qualifiedLaneBinding(base, g, lane) {
			return RebootGenerationSetLane
		}
	}
	return ""
}

// Transition record kinds a version 3 graph node may bind (design §4.6).
const (
	RecoveryTransitionExecution           = "execution"
	RecoveryTransitionResumed             = "resumed"
	RecoveryTransitionPredecessorDisposal = "predecessor_disposal"
	RecoveryTransitionCollection          = "collection"
	RecoveryTransitionCleanup             = "cleanup"
)

// RecoveryTransitionBinding is the typed binding a version 3 graph node
// carries for a cross-generation transition record. TypedSHA256 is the
// executor-level digest the control plane holds in its own row; the node's
// raw ContentSHA256 is unchanged. It is observation, never authority.
type RecoveryTransitionBinding struct {
	OperationID            string `json:"operation_id"`
	Kind                   string `json:"kind"`
	SourceGenerationSHA256 string `json:"source_generation_sha256"`
	TargetGenerationSHA256 string `json:"target_generation_sha256"`
	TypedSHA256            string `json:"typed_sha256"`
}

func (b RecoveryTransitionBinding) valid(members map[string]bool) bool {
	switch b.Kind {
	case RecoveryTransitionExecution, RecoveryTransitionResumed, RecoveryTransitionPredecessorDisposal, RecoveryTransitionCollection, RecoveryTransitionCleanup:
	default:
		return false
	}
	return operationPattern.MatchString(b.OperationID) && digestPattern.MatchString(b.TypedSHA256) && b.SourceGenerationSHA256 != b.TargetGenerationSHA256 && members[b.SourceGenerationSHA256] && members[b.TargetGenerationSHA256]
}

// RecoveryUndeliveredTransition is the control plane's claim that an
// admitted transition attempt was never execution-authorized (design §4.5
// step 4). The host must prove that nothing of the attempt exists.
type RecoveryUndeliveredTransition struct {
	OwnerOperationID     string `json:"owner_operation_id"`
	OperationID          string `json:"operation_id"`
	CheckpointID         string `json:"checkpoint_id"`
	PriorOwnershipSHA256 string `json:"prior_ownership_sha256"`
	ManifestSHA256       string `json:"manifest_sha256"`
}

func (u RecoveryUndeliveredTransition) valid() bool {
	return operationPattern.MatchString(u.OwnerOperationID) && operationPattern.MatchString(u.OperationID) && operationPattern.MatchString(u.CheckpointID) && u.OperationID != u.OwnerOperationID && digestPattern.MatchString(u.PriorOwnershipSHA256) && digestPattern.MatchString(u.ManifestSHA256)
}

// rebootUndeliveredClaimsValid: strictly ordered by operation, each claim
// structurally valid. Membership and absence are checked by the callers.
func rebootUndeliveredClaimsValid(claims []RecoveryUndeliveredTransition) bool {
	last := ""
	for _, u := range claims {
		if !u.valid() || u.OperationID <= last {
			return false
		}
		last = u.OperationID
	}
	return true
}
