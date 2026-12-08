package hostruntime

import (
	"errors"
	"reflect"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
)

// These contracts describe a proposed transition. Shape/diff validation is not
// authorization, qualification, provenance verification, or permission to launch.
const CheckpointTransitionContract = "same-boot-helper-cgroup-v1"

var ErrCheckpointTransition = errors.New("checkpoint execution environment transition rejected")

type CheckpointTransitionPolicy struct {
	Version               int       `json:"version"`
	PolicyID              string    `json:"policy_id"`
	Contract              string    `json:"contract"`
	SourceHelperSHA256    string    `json:"source_helper_sha256"`
	TargetHelperSHA256    string    `json:"target_helper_sha256"`
	AuditEvidenceSHA256   string    `json:"audit_evidence_sha256"`
	AllowCgroupRecreation bool      `json:"allow_cgroup_recreation"`
	NotBefore             time.Time `json:"not_before"`
	ExpiresAt             time.Time `json:"expires_at"`
}

func (p CheckpointTransitionPolicy) Valid() bool {
	return p.Version == 1 && operationPattern.MatchString(p.PolicyID) && p.Contract == CheckpointTransitionContract && digestPattern.MatchString(p.SourceHelperSHA256) && digestPattern.MatchString(p.TargetHelperSHA256) && digestPattern.MatchString(p.AuditEvidenceSHA256) && checkpointTime(p.NotBefore) && checkpointTime(p.ExpiresAt) && p.ExpiresAt.After(p.NotBefore)
}
func (p CheckpointTransitionPolicy) ValidAt(now time.Time) bool {
	return p.Valid() && !now.Before(p.NotBefore) && now.Before(p.ExpiresAt)
}
func (p CheckpointTransitionPolicy) SHA256() string {
	if !p.Valid() {
		return ""
	}
	return snapshotHash(p)
}

// Root and Qualification are different observed identities. Evidence references
// must be resolved to protected records by the caller; no digest supplied here
// proves its own provenance. Both historical preimages are mandatory.
type CheckpointTransitionEnvironment struct {
	Root                    HostGeneration           `json:"root"`
	Qualification           HostGeneration           `json:"qualification"`
	RootToLaneBindingSHA256 string                   `json:"root_to_lane_binding_sha256"`
	ProvenanceSHA256        string                   `json:"provenance_sha256"`
	Compatibility           checkpoint.Compatibility `json:"compatibility"`
}
type CheckpointTransitionEvidence struct {
	Version                    int                             `json:"version"`
	NodeID                     string                          `json:"node_id"`
	CheckpointID               string                          `json:"checkpoint_id"`
	ManifestSHA256             string                          `json:"manifest_sha256"`
	ExpectedOwnershipSHA256    string                          `json:"expected_ownership_sha256"`
	SourceNodeGenerationSHA256 string                          `json:"source_node_generation_sha256"`
	TargetNodeGenerationSHA256 string                          `json:"target_node_generation_sha256"`
	PolicySHA256               string                          `json:"policy_sha256"`
	Source                     CheckpointTransitionEnvironment `json:"source"`
	Target                     CheckpointTransitionEnvironment `json:"target"`
}

func (e CheckpointTransitionEvidence) SHA256() string {
	if !e.Valid() {
		return ""
	}
	return snapshotHash(e)
}
func (e CheckpointTransitionEvidence) Valid() bool {
	return e.Version == 1 && e.NodeID != "" && len(e.NodeID) <= 128 && operationPattern.MatchString(e.CheckpointID) && digestPattern.MatchString(e.ManifestSHA256) && digestPattern.MatchString(e.ExpectedOwnershipSHA256) && digestPattern.MatchString(e.PolicySHA256) && transitionEnvironmentValid(e.Source) && transitionEnvironmentValid(e.Target) && e.SourceNodeGenerationSHA256 == e.Source.Qualification.hash() && e.TargetNodeGenerationSHA256 == e.Target.Qualification.hash() && e.SourceNodeGenerationSHA256 != e.TargetNodeGenerationSHA256
}
func transitionGenerationComplete(g HostGeneration) bool {
	return g.valid() && g.Artifacts.Valid() && g.ResourceEnvelope != nil && g.ResourceEnvelope.Valid() && digestPattern.MatchString(g.PreflightPolicySHA256) && g.RuntimeProfile != nil && g.CgroupDevice != 0 && g.CgroupInode != 0 && g.WorkspaceDevice != 0
}
func transitionEnvironmentValid(e CheckpointTransitionEnvironment) bool {
	a, b := e.Root, e.Qualification
	if !transitionGenerationComplete(a) || !transitionGenerationComplete(b) || !digestPattern.MatchString(e.RootToLaneBindingSHA256) || !digestPattern.MatchString(e.ProvenanceSHA256) || !e.Compatibility.Valid() {
		return false
	}
	// Lane profile, shape, and workspace are distinct. Their authenticated relation
	// is an external gate, never inferred from matching host fields or path names.
	if a.WorkspaceDevice != b.WorkspaceDevice || a.WorkspaceInode == b.WorkspaceInode || a.ProfileSHA256 == b.ProfileSHA256 {
		return false
	}
	return a.BootID == b.BootID && a.MachineIDHash == b.MachineIDHash && a.Architecture == b.Architecture && a.Kernel == b.Kernel && a.CPUIdentitySHA256 == b.CPUIdentitySHA256 && a.HelperSHA256 == b.HelperSHA256 && a.CgroupDevice == b.CgroupDevice && a.CgroupInode == b.CgroupInode && a.FilesystemType == b.FilesystemType && a.PreflightPolicySHA256 == b.PreflightPolicySHA256 && reflect.DeepEqual(a.Artifacts, b.Artifacts) && reflect.DeepEqual(a.ResourceEnvelope, b.ResourceEnvelope) && e.Compatibility.HostBootID == a.BootID && e.Compatibility.HostID == a.MachineIDHash && e.Compatibility.Architecture == a.Architecture && e.Compatibility.HostKernel == a.Kernel && e.Compatibility.CPUFingerprintSHA256 == a.CPUIdentitySHA256
}

// ValidateCheckpointTransitionDiff permits only the explicit exact helper pair
// and optional delegated-cgroup identity replacement. All other generation and
// RAM-compatibility fields remain equal. Callers must separately verify evidence
// provenance, current policy approval/revocation/time, qualification, artifacts,
// old-runtime fencing, current cgroup delegation, ownership, and signed authority.
func ValidateCheckpointTransitionDiff(p CheckpointTransitionPolicy, e CheckpointTransitionEvidence) error {
	if !p.Valid() || !e.Valid() || e.PolicySHA256 != p.SHA256() || e.Source.Compatibility != e.Target.Compatibility {
		return ErrCheckpointTransition
	}
	for _, pair := range [][2]HostGeneration{{e.Source.Root, e.Target.Root}, {e.Source.Qualification, e.Target.Qualification}} {
		a, b := pair[0], pair[1]
		if a.HelperSHA256 != p.SourceHelperSHA256 || b.HelperSHA256 != p.TargetHelperSHA256 {
			return ErrCheckpointTransition
		}
		if !p.AllowCgroupRecreation && (a.CgroupDevice != b.CgroupDevice || a.CgroupInode != b.CgroupInode) {
			return ErrCheckpointTransition
		}
		// Compare independent copies; no input or historical generation is rewritten.
		// Clear only the explicitly allowed fields on both comparison values. This is
		// not legacy ownership/command validation and never produces an execution ID.
		a.HelperSHA256, b.HelperSHA256 = "", ""
		if p.AllowCgroupRecreation {
			a.CgroupDevice, b.CgroupDevice = 0, 0
			a.CgroupInode, b.CgroupInode = 0, 0
		}
		aa, ba := *a.Artifacts, *b.Artifacts
		aa.Helper, ba.Helper = "", ""
		a.Artifacts, b.Artifacts = &aa, &ba
		ar, br := *a.ResourceEnvelope, *b.ResourceEnvelope
		ar.NodeExecutableSHA256, br.NodeExecutableSHA256 = "", ""
		a.ResourceEnvelope, b.ResourceEnvelope = &ar, &br
		if !reflect.DeepEqual(a, b) {
			return ErrCheckpointTransition
		}
	}
	return nil
}
