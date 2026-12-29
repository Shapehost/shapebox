package hostruntime

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/fsidentity"
	"github.com/shapehost/shapebox/internal/runtimeprofile"
	"regexp"
)

var bootIDPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// HostGeneration binds a smoke to the execution environment. It is not a
// migration compatibility guarantee, a capacity reservation, or a Ready grant.
type HostGeneration struct {
	ResourceEnvelope        *ResourceEnvelope     `json:"resource_envelope,omitempty"`
	RuntimeProfile          *runtimeprofile.Shape `json:"runtime_profile,omitempty"`
	RuntimeProfileSHA256    string                `json:"runtime_profile_sha256,omitempty"`
	CgroupDevice            uint64                `json:"cgroup_device,omitempty"`
	CgroupInode             uint64                `json:"cgroup_inode,omitempty"`
	Artifacts               *RuntimeArtifacts     `json:"artifacts,omitempty"`
	PreflightPolicySHA256   string                `json:"preflight_policy_sha256,omitempty"`
	Version                 int                   `json:"version"`
	BootID                  string                `json:"boot_id"`
	MachineIDHash           string                `json:"machine_id_hash"`
	Architecture            string                `json:"architecture"`
	Kernel                  string                `json:"kernel"`
	CPUIdentitySHA256       string                `json:"cpu_identity_sha256"`
	HelperSHA256            string                `json:"helper_sha256"`
	ProfileSHA256           string                `json:"profile_sha256"`
	WorkspaceFilesystemUUID string                `json:"workspace_filesystem_uuid,omitempty"`
	WorkspaceDevice         uint64                `json:"workspace_device"`
	WorkspaceInode          uint64                `json:"workspace_inode"`
	FilesystemType          int64                 `json:"filesystem_type"`
}

func (g HostGeneration) valid() bool {
	return (g.WorkspaceFilesystemUUID == "" || (g.WorkspaceDevice != 0 && g.workspaceStamp().Valid())) && (g.ResourceEnvelope == nil || (g.ResourceEnvelope.Valid() && g.ResourceEnvelope.NodeExecutableSHA256 == g.HelperSHA256)) && g.ValidRuntimeProfile() && ((g.CgroupDevice == 0 && g.CgroupInode == 0) || (g.CgroupDevice != 0 && g.CgroupInode != 0)) && (g.Artifacts == nil || (g.Artifacts.Valid() && g.Artifacts.Architecture == g.Architecture && g.Artifacts.Helper == g.HelperSHA256)) && (g.PreflightPolicySHA256 == "" || digestPattern.MatchString(g.PreflightPolicySHA256)) && g.Version == 1 && bootIDPattern.MatchString(g.BootID) && digestPattern.MatchString(g.MachineIDHash) && g.Architecture != "" && len(g.Architecture) <= 32 && g.Kernel != "" && len(g.Kernel) <= 512 && digestPattern.MatchString(g.CPUIdentitySHA256) && digestPattern.MatchString(g.HelperSHA256) && digestPattern.MatchString(g.ProfileSHA256) && g.WorkspaceInode != 0 && g.FilesystemType != 0
}
func (g HostGeneration) workspaceStamp() fsidentity.Stamp {
	if g.WorkspaceFilesystemUUID == "" {
		return fsidentity.Stamp{}
	}
	return fsidentity.Stamp{BootID: g.BootID, FilesystemUUID: g.WorkspaceFilesystemUUID}
}
func (g HostGeneration) hash() string {
	b, _ := json.Marshal(g)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// ValidQualificationEvidence checks a complete, network-enabled Linux smoke.
// Authorization, server challenge/epoch, freshness and current host state are
// separate control-plane checks; this predicate alone cannot grant Ready.
func (r Receipt) ValidSmokeEvidence() bool {
	e := r.Evidence
	if r.HostGeneration == nil {
		return false
	}
	limits := runtimeCgroupLimits(r.HostGeneration.EffectiveRuntimeProfile())
	return r.Version == 2 && r.Scope == "linux_smoke_only" && !r.Ready && r.Success && r.ErrorCode == "" && operationPattern.MatchString(r.OperationID) && r.HostGeneration != nil && r.HostGeneration.valid() && r.HostGeneration.Architecture == "amd64" && r.GenerationSHA256 == r.HostGeneration.hash() && r.ProfileSHA256 == r.HostGeneration.ProfileSHA256 && !r.StartedAt.IsZero() && r.CompletedAt.After(r.StartedAt) && e.Network.PassedForProfile(r.HostGeneration.EffectiveRuntimeProfile()) && e.CgroupLimits["memory.max"] == limits["memory.max"] && e.CgroupLimits["cpu.max"] == limits["cpu.max"] && e.CgroupLimits["pids.max"] == limits["pids.max"] && e.CgroupVerified && e.CleanupVerified && e.ChrootVerified && e.NetworkNamespaceVerified && e.GuestReady && e.BlockProbeVerified && e.RuntimeUID != 0 && e.SeccompMode == 2 && e.VMState == "Running" && bootIDPattern.MatchString(e.GuestBootID)
}

// GenerationObservation is a fresh read-only observation, never readiness.
type GenerationObservation struct {
	// RuntimeProfiles describes the initialized helper backend for this observation.
	// It is capability metadata, not qualification evidence or a Ready grant.
	RuntimeProfiles   []string       `json:"runtime_profiles,omitempty"`
	Version           int            `json:"version"`
	Scope             string         `json:"scope"`
	Ready             bool           `json:"ready"`
	Generation        HostGeneration `json:"generation"`
	SHA256            string         `json:"sha256"`
	RestrictedNetwork bool           `json:"restricted_network"`
}

func (g GenerationObservation) Valid() bool {
	if len(g.RuntimeProfiles) > 16 {
		return false
	}
	seen := map[string]bool{}
	for _, digest := range g.RuntimeProfiles {
		if !digestPattern.MatchString(digest) || seen[digest] {
			return false
		}
		seen[digest] = true
	}
	return g.Version == 1 && g.Scope == "generation_observation" && !g.Ready && g.Generation.valid() && g.SHA256 == g.Generation.hash()
}

// ValidQualificationEvidence requires the current policy-bound evidence format.
func (r Receipt) ValidQualificationEvidence() bool {
	return r.ValidSmokeEvidence() && r.Evidence.Storage.Passed() && r.HostGeneration.ValidQualificationGeneration()
}

// ValidQualificationGeneration is the host-generation part of
// ValidQualificationEvidence: a valid amd64 generation with valid artifacts
// and a preflight policy digest. Restart applies it, without the smoke
// evidence, to a prior generation read from a live receipt or from the
// compacted anchor ledger (docs/qualification-anchor-retention.md §1.2).
func (g *HostGeneration) ValidQualificationGeneration() bool {
	return g != nil && g.valid() && g.Architecture == "amd64" && g.Artifacts.Valid() && digestPattern.MatchString(g.PreflightPolicySHA256)
}

// SHA256 is the generation digest: the SHA-256 of its JSON encoding, the
// value a receipt's GenerationSHA256 must equal.
func (g HostGeneration) SHA256() string {
	return g.hash()
}

func (g HostGeneration) ValidRuntimeProfile() bool {
	return validRuntimeProfile(g.RuntimeProfile, g.RuntimeProfileSHA256)
}
func (g HostGeneration) EffectiveRuntimeProfile() runtimeprofile.Shape {
	return effectiveRuntimeProfile(g.RuntimeProfile)
}
