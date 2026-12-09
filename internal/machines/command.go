package machines

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/guestbootstrap"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"regexp"
	"time"
)

type Command struct {
	CheckpointTransition   *hostruntime.TransitionResumeCommand       `json:"checkpoint_transition,omitempty"`
	ColdOrigin             *hostruntime.CheckpointColdOrigin          `json:"cold_origin,omitempty"`
	CheckpointColdRecovery *hostruntime.CheckpointColdRecoveryCommand `json:"checkpoint_cold_recovery,omitempty"`
	CheckpointResume       *hostruntime.ResumeCommand                 `json:"checkpoint_resume,omitempty"`
	PublicationRestore     *hostruntime.PublicationRestoreSource      `json:"publication_restore,omitempty"`
	RestoreProjectID       string                                     `json:"restore_project_id,omitempty"`
	SnapshotID             string                                     `json:"snapshot_id,omitempty"`
	SnapshotManifestSHA256 string                                     `json:"snapshot_manifest_sha256,omitempty"`
	RestoreIdentity        *guestbootstrap.RestoreIdentity            `json:"restore_identity,omitempty"`
	PreviousOperationID    string                                     `json:"previous_operation_id,omitempty"`
	PreviousCommandSHA256  string                                     `json:"previous_command_sha256,omitempty"`
	DiskOwnerOperationID   string                                     `json:"disk_owner_operation_id,omitempty"`
	Version                int                                        `json:"version"`
	Action                 string                                     `json:"action"`
	MachineID              string                                     `json:"machine_id"`
	OperationID            string                                     `json:"operation_id"`
	AssignmentID           string                                     `json:"assignment_id"`
	NodeID                 string                                     `json:"node_id"`
	NodeGeneration         string                                     `json:"node_generation_sha256"`
	Epoch                  int64                                      `json:"assignment_epoch"`
	Generation             int64                                      `json:"generation"`
	Template               TemplateSpec                               `json:"template"`
	Artifacts              json.RawMessage                            `json:"artifacts"`
	ReservedVCPUs          int64                                      `json:"reserved_vcpus"`
	ReservedMemoryMiB      int64                                      `json:"reserved_memory_mib"`
	ReservedDiskMiB        int64                                      `json:"reserved_disk_mib"`
}

var commandID = regexp.MustCompile(`^[0-9a-f]{32}$`)
var commandHash = regexp.MustCompile(`^[0-9a-f]{64}$`)

func (c Command) Valid() bool {
	if c.Version == 7 {
		return c.validCheckpointTransition()
	}
	if c.CheckpointTransition != nil {
		return false
	}
	if c.ColdOrigin != nil && (!c.ColdOrigin.Valid() || (c.Version != 2 && c.Version != 5) || c.DiskOwnerOperationID != c.ColdOrigin.ColdOperationID || c.Generation <= c.ColdOrigin.ColdGeneration) {
		return false
	}
	if c.Version == 6 {
		return c.validCheckpointColdRecovery()
	}
	if c.CheckpointColdRecovery != nil {
		return false
	}
	if c.Version == 5 {
		return c.validCheckpointResume()
	}
	if c.CheckpointResume != nil {
		return false
	}
	var a hostruntime.RuntimeArtifacts
	if json.Unmarshal(c.Artifacts, &a) != nil || !a.Valid() {
		return false
	}
	if !c.validRestoreOrigin() {
		return false
	}
	s := c.Template
	if !s.ValidRuntimeProfile() {
		return false
	}
	return ((((c.Version == 3 && c.Action == "machine.restore" && c.PublicationRestore == nil) || (c.Version == 4 && c.Action == "machine.restore.publication" && c.PublicationRestore != nil)) && c.Generation == 1 && c.PreviousOperationID == "" && c.PreviousCommandSHA256 == "" && c.DiskOwnerOperationID == "" && c.RestoreIdentity != nil && c.RestoreIdentity.OperationID == c.OperationID && a.Initrd != "") || (c.Version == 1 && c.Action == "machine.create" && c.Generation == 1 && c.PreviousOperationID == "" && c.PreviousCommandSHA256 == "" && c.DiskOwnerOperationID == "") || (c.Version == 2 && c.Action == "machine.start" && c.Generation >= 2 && c.Generation <= 1024 && commandID.MatchString(c.PreviousOperationID) && c.PreviousOperationID != c.OperationID && commandHash.MatchString(c.PreviousCommandSHA256) && commandID.MatchString(c.DiskOwnerOperationID))) && commandID.MatchString(c.MachineID) && commandID.MatchString(c.OperationID) && commandID.MatchString(c.AssignmentID) && text(c.NodeID, 128) && commandHash.MatchString(c.NodeGeneration) && c.Epoch == 1 && validNetworkMode(s.NetworkMode) && text(s.Name, 128) && text(s.Pool, 128) && text(s.ArtifactPolicyID, 128) && s.VCPUs > 0 && s.VCPUs <= 1024 && s.MemoryMiB > 0 && s.MemoryMiB <= 1<<30 && s.OverheadMiB > 0 && s.OverheadMiB <= 1<<30 && s.DiskMiB > 0 && s.DiskMiB <= 1<<40 && s.SnapshotMiB > 0 && s.SnapshotMiB <= 1<<40 && c.ReservedVCPUs == s.VCPUs && c.ReservedMemoryMiB == s.MemoryMiB+s.OverheadMiB && c.ReservedDiskMiB == s.DiskMiB+s.SnapshotMiB
}

// SHA256 canonicalizes JSON object keys, including the nested artifact manifest.
func (c Command) SHA256() string {
	if c.Version == 7 {
		if !c.Valid() {
			return ""
		}
		return c.CheckpointTransition.SHA256()
	}
	if c.Version == 6 {
		if !c.Valid() {
			return ""
		}
		return c.CheckpointColdRecovery.SHA256()
	}
	if c.Version == 5 {
		if !c.Valid() {
			return ""
		}
		return c.CheckpointResume.SHA256()
	}
	return c.canonicalSHA256()
}
func (c Command) canonicalSHA256() string {
	raw, _ := json.Marshal(c)
	var value any
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if d.Decode(&value) != nil {
		return ""
	}
	raw, _ = json.Marshal(value)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

type CommandReceipt struct {
	OperationID   string    `json:"operation_id"`
	AssignmentID  string    `json:"assignment_id"`
	NodeID        string    `json:"node_id"`
	CommandSHA256 string    `json:"command_sha256"`
	ReceivedAt    time.Time `json:"received_at"`
	Scope         string    `json:"scope"`
	Executed      bool      `json:"executed"`
}

func (c Command) validRestoreOrigin() bool {
	if c.PublicationRestore != nil {
		p := c.PublicationRestore
		var a hostruntime.RuntimeArtifacts
		if (c.Version != 4 && c.Version != 2) || !p.Valid() || p.Snapshot.Command.ProjectID != c.RestoreProjectID || p.Snapshot.Command.SnapshotID != c.SnapshotID || p.Snapshot.SHA256() != c.SnapshotManifestSHA256 || json.Unmarshal(c.Artifacts, &a) != nil || a.Initrd == "" || a.Initrd != p.Snapshot.Command.InitrdSHA256 || a.Kernel != p.Snapshot.Command.KernelSHA256 || a.RootFS != p.Snapshot.Command.RootFSSHA256 || a.DataDisk != p.Snapshot.Command.DataDiskSHA256 || c.Template.ArtifactPolicyID != p.Snapshot.Command.ArtifactPolicyID {
			return false
		}
		profile, _ := json.Marshal(c.Template.RuntimeProfile)
		sourceProfile, _ := json.Marshal(p.Snapshot.Command.RuntimeProfile)
		if !bytes.Equal(profile, sourceProfile) {
			return false
		}
	}

	if c.RestoreIdentity == nil {
		return c.RestoreProjectID == "" && c.SnapshotID == "" && c.SnapshotManifestSHA256 == "" && c.Version != 3 && c.Version != 4 && c.PublicationRestore == nil
	}
	return text(c.RestoreProjectID, 128) && c.Version != 1 && c.RestoreIdentity.Validate() == nil && c.RestoreIdentity.SnapshotID == c.SnapshotID && c.RestoreIdentity.MachineID == c.MachineID && commandHash.MatchString(c.SnapshotManifestSHA256)
}

func (c Command) PublicationRestoreSpec() (hostruntime.PublicationRestoreSpec, error) {
	if !c.Valid() || c.Version != 4 || c.PublicationRestore == nil || c.RestoreIdentity == nil {
		return hostruntime.PublicationRestoreSpec{}, ErrInvalid
	}
	spec := hostruntime.PublicationRestoreSpec{Restore: hostruntime.SnapshotRestoreSpec{SnapshotID: c.SnapshotID, ManifestSHA256: c.SnapshotManifestSHA256, ProjectID: c.RestoreProjectID, OperationID: c.OperationID, CommandSHA256: c.SHA256(), NetworkMode: c.Template.EffectiveNetworkMode(), RuntimeProfile: c.Template.RuntimeProfile, Identity: *c.RestoreIdentity}, Source: *c.PublicationRestore}
	if !spec.Valid() {
		return hostruntime.PublicationRestoreSpec{}, ErrInvalid
	}
	return spec, nil
}
