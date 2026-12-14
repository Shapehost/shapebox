package hostruntime

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/runtimeprofile"
	"strings"
	"time"
)

// ErrSnapshotUnavailable permits a scheduling retry of this operation.
// It never proves completion or authorizes retrying an invalid receipt.
var ErrSnapshotUnavailable = errors.New("snapshot unavailable; exact operation retained")

// SnapshotCommand is immutable. Fresh execution authority is supplied separately
// by a short-lived signed grant; retrying never changes this command's identity.
type SnapshotCommand struct {
	Version                    int                   `json:"version"`
	Action                     string                `json:"action"`
	OperationID                string                `json:"operation_id"`
	SnapshotID                 string                `json:"snapshot_id"`
	ProjectID                  string                `json:"project_id"`
	SourceMachineID            string                `json:"source_machine_id"`
	SourceGeneration           int64                 `json:"source_generation"`
	SourceAssignmentID         string                `json:"source_assignment_id"`
	SourceAssignmentEpoch      int64                 `json:"source_assignment_epoch"`
	SourceStartOperationID     string                `json:"source_start_operation_id"`
	SourceStartCommandSHA256   string                `json:"source_start_command_sha256"`
	DiskOwnerOperationID       string                `json:"disk_owner_operation_id"`
	SourceNodeID               string                `json:"source_node_id"`
	SourceNodeGenerationSHA256 string                `json:"source_node_generation_sha256"`
	StopOperationID            string                `json:"stop_operation_id"`
	ShutdownEvidenceSHA256     string                `json:"shutdown_evidence_sha256"`
	QualifiedProfileSHA256     string                `json:"qualified_profile_sha256"`
	ArtifactPolicyID           string                `json:"artifact_policy_id"`
	InitrdSHA256               string                `json:"initrd_sha256,omitempty"`
	KernelSHA256               string                `json:"kernel_sha256"`
	RootFSSHA256               string                `json:"rootfs_sha256"`
	DataDiskSHA256             string                `json:"data_disk_sha256"`
	RuntimeProfile             *runtimeprofile.Shape `json:"runtime_profile,omitempty"`
	RuntimeProfileSHA256       string                `json:"runtime_profile_sha256,omitempty"`
	SnapshotManifestSHA256     string                `json:"snapshot_manifest_sha256,omitempty"`
	IssuedAt                   time.Time             `json:"issued_at"`
}

func snapshotText(v string) bool {
	return len(v) > 0 && len(v) <= 128 && strings.TrimSpace(v) == v && !strings.ContainsAny(v, "\x00\r\n")
}
func (c SnapshotCommand) Valid() bool {
	if (c.InitrdSHA256 != "" && !digestPattern.MatchString(c.InitrdSHA256)) || c.Version != 1 || (c.Action != "create" && c.Action != "delete") || !snapshotText(c.ProjectID) || !snapshotText(c.SourceNodeID) || !snapshotText(c.ArtifactPolicyID) || c.SourceGeneration < 1 || c.SourceAssignmentEpoch < 1 || c.IssuedAt.IsZero() || !validRuntimeProfile(c.RuntimeProfile, c.RuntimeProfileSHA256) {
		return false
	}
	for _, v := range []string{c.OperationID, c.SnapshotID, c.SourceMachineID, c.SourceAssignmentID, c.SourceStartOperationID, c.DiskOwnerOperationID, c.StopOperationID} {
		if !operationPattern.MatchString(v) {
			return false
		}
	}
	for _, v := range []string{c.SourceStartCommandSHA256, c.SourceNodeGenerationSHA256, c.ShutdownEvidenceSHA256, c.QualifiedProfileSHA256, c.KernelSHA256, c.RootFSSHA256, c.DataDiskSHA256} {
		if !digestPattern.MatchString(v) {
			return false
		}
	}
	return c.Action == "create" && c.SnapshotManifestSHA256 == "" || c.Action == "delete" && digestPattern.MatchString(c.SnapshotManifestSHA256)
}
func (c SnapshotCommand) Canonical() SnapshotCommand {
	c.IssuedAt = c.IssuedAt.UTC()
	c.RuntimeProfile = cloneRuntimeProfile(c.RuntimeProfile)
	return c
}
func snapshotHash(v any) string {
	b, _ := json.Marshal(v)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}
func (c SnapshotCommand) SHA256() string               { return snapshotHash(c.Canonical()) }
func ShutdownEvidenceSHA256(e ShutdownEvidence) string { return snapshotHash(e) }

type SnapshotDisk struct {
	Bytes  int64  `json:"bytes"`
	SHA256 string `json:"sha256"`
}
type SnapshotManifest struct {
	Version     int             `json:"version"`
	Command     SnapshotCommand `json:"command"`
	Consistency string          `json:"consistency"`
	Durability  string          `json:"durability"`
	Root        SnapshotDisk    `json:"root"`
	Data        SnapshotDisk    `json:"data"`
	CreatedAt   time.Time       `json:"created_at"`
}

func (m SnapshotManifest) Valid() bool {
	return m.Version == 1 && m.Command.Valid() && m.Command.Action == "create" && m.Consistency == "offline" && m.Durability == "local_ready" && !m.CreatedAt.IsZero() && !m.CreatedAt.Before(m.Command.IssuedAt) && m.Root.Bytes > 0 && m.Data.Bytes > 0 && m.Root.Bytes <= 1<<40 && m.Data.Bytes <= 1<<40 && m.Root.Bytes+m.Data.Bytes <= effectiveRuntimeProfile(m.Command.RuntimeProfile).DiskMiB<<20 && digestPattern.MatchString(m.Root.SHA256) && digestPattern.MatchString(m.Data.SHA256)
}
func (m SnapshotManifest) SHA256() string {
	m.Command = m.Command.Canonical()
	m.CreatedAt = m.CreatedAt.UTC()
	return snapshotHash(m)
}

type SnapshotResult struct {
	Version        int               `json:"version"`
	OperationID    string            `json:"operation_id"`
	CommandSHA256  string            `json:"command_sha256"`
	SnapshotID     string            `json:"snapshot_id"`
	State          string            `json:"state"`
	Manifest       *SnapshotManifest `json:"manifest,omitempty"`
	ManifestSHA256 string            `json:"manifest_sha256"`
}

func (r SnapshotResult) ValidateFor(c SnapshotCommand) error {
	if !c.Valid() || r.Version != 1 || r.OperationID != c.OperationID || r.CommandSHA256 != c.SHA256() || r.SnapshotID != c.SnapshotID || r.Manifest == nil || !r.Manifest.Valid() || r.ManifestSHA256 != r.Manifest.SHA256() {
		return ErrInvalid
	}
	if c.Action == "create" {
		if r.State != "ready" || r.Manifest.Command.SHA256() != c.SHA256() {
			return ErrInvalid
		}
	} else if r.State != "deleted" || r.ManifestSHA256 != c.SnapshotManifestSHA256 || !sameSnapshotSource(r.Manifest.Command, c) {
		return ErrInvalid
	}
	return nil
}

func sameSnapshotSource(a, b SnapshotCommand) bool {
	a.Action = "create"
	b.Action = "create"
	a.OperationID = b.OperationID
	a.IssuedAt = b.IssuedAt
	a.SnapshotManifestSHA256 = ""
	b.SnapshotManifestSHA256 = ""
	return a.SHA256() == b.SHA256()
}
