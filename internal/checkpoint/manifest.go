// Package checkpoint defines full, local execution checkpoints. These are not
// offline disk snapshots and make no cross-host or universal CPU compatibility claim.
package checkpoint

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/shapehost/shapebox/internal/runtimeprofile"
)

const (
	RootFileName     = "root.ext4"
	DataFileName     = "data.ext4"
	MemoryFileName   = "memory.bin"
	StateFileName    = "state.bin"
	MaxManifestBytes = 64 << 10
	MaxStateBytes    = 64 << 20
)

var identifier = regexp.MustCompile(`^[0-9a-f]{32}$`)
var digest = regexp.MustCompile(`^[0-9a-f]{64}$`)
var bootID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
var ErrManifest = errors.New("invalid checkpoint manifest")

type Source struct {
	DiskOwnerOperationID string `json:"disk_owner_operation_id"`
	ArtifactPolicyID     string `json:"artifact_policy_id"`
	NetworkMode          string `json:"network_mode"`
	ProjectID            string `json:"project_id"`
	MachineID            string `json:"machine_id"`
	Generation           int64  `json:"generation"`
	AssignmentID         string `json:"assignment_id"`
	AssignmentEpoch      int64  `json:"assignment_epoch"`
	NodeID               string `json:"node_id"`
	NodeGenerationSHA256 string `json:"node_generation_sha256"`
	StartOperationID     string `json:"start_operation_id"`
	StartCommandSHA256   string `json:"start_command_sha256"`
	SuspendOperationID   string `json:"suspend_operation_id"`
	SuspendCommandSHA256 string `json:"suspend_command_sha256"`
	ProfileSHA256        string `json:"profile_sha256"`
	RuntimeProfileSHA256 string `json:"runtime_profile_sha256"`
	KernelSHA256         string `json:"kernel_sha256"`
	RootFSSHA256         string `json:"rootfs_sha256"`
	DataDiskSHA256       string `json:"data_disk_sha256"`
	InitrdSHA256         string `json:"initrd_sha256,omitempty"`
	FirecrackerSHA256    string `json:"firecracker_sha256"`
	JailerSHA256         string `json:"jailer_sha256"`
	GuestBootID          string `json:"guest_boot_id"`
}

// Compatibility is exact and comparable. Host fingerprints are supplied by the
// trusted runtime observer; syntactic validity alone does not establish compatibility.
type Compatibility struct {
	Architecture               string `json:"architecture"`
	HostID                     string `json:"host_id"`
	HostBootID                 string `json:"host_boot_id"`
	HostKernel                 string `json:"host_kernel"`
	CPUFingerprintSHA256       string `json:"cpu_fingerprint_sha256"`
	MicrocodeFingerprintSHA256 string `json:"microcode_fingerprint_sha256"`
	FirecrackerVersion         string `json:"firecracker_version"`
	JailerVersion              string `json:"jailer_version"`
	DeviceLayoutSHA256         string `json:"device_layout_sha256"`
}
type Artifact struct {
	Bytes  int64  `json:"bytes"`
	SHA256 string `json:"sha256"`
}
type Artifacts struct {
	Root   Artifact `json:"root"`
	Data   Artifact `json:"data"`
	Memory Artifact `json:"memory"`
	State  Artifact `json:"state"`
}
type Manifest struct {
	Network       *NetworkSnapshot     `json:"network,omitempty"`
	Kind          string               `json:"kind"`
	Durability    string               `json:"durability"`
	SnapshotType  string               `json:"snapshot_type"`
	Version       int                  `json:"version"`
	CheckpointID  string               `json:"checkpoint_id"`
	Source        Source               `json:"source"`
	Compatibility Compatibility        `json:"compatibility"`
	Resources     runtimeprofile.Shape `json:"resources"`
	Artifacts     Artifacts            `json:"artifacts"`
	CreatedAt     time.Time            `json:"created_at"`
}

func boundedText(s string, n int) bool {
	if s == "" || len(s) > n || !utf8.ValidString(s) || strings.TrimSpace(s) != s {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}
func (s Source) Valid() bool {
	for _, id := range []string{s.DiskOwnerOperationID, s.ProjectID, s.MachineID, s.AssignmentID, s.StartOperationID, s.SuspendOperationID} {
		if !identifier.MatchString(id) {
			return false
		}
	}
	for _, hash := range []string{s.NodeGenerationSHA256, s.StartCommandSHA256, s.SuspendCommandSHA256, s.ProfileSHA256, s.RuntimeProfileSHA256, s.KernelSHA256, s.RootFSSHA256, s.DataDiskSHA256, s.FirecrackerSHA256, s.JailerSHA256} {
		if !digest.MatchString(hash) {
			return false
		}
	}
	return boundedText(s.ArtifactPolicyID, 128) && (s.NetworkMode == "isolated_no_nic" || s.NetworkMode == "restricted_ipv4_egress") && s.Generation >= 1 && s.Generation <= 1024 && s.AssignmentEpoch == 1 && s.StartOperationID != s.SuspendOperationID && s.StartCommandSHA256 != s.SuspendCommandSHA256 && boundedText(s.NodeID, 128) && bootID.MatchString(s.GuestBootID) && (s.InitrdSHA256 == "" || digest.MatchString(s.InitrdSHA256))
}
func (c Compatibility) Valid() bool {
	return (c.Architecture == "amd64" || c.Architecture == "arm64") && boundedText(c.HostID, 128) && bootID.MatchString(c.HostBootID) && boundedText(c.HostKernel, 256) && digest.MatchString(c.CPUFingerprintSHA256) && digest.MatchString(c.MicrocodeFingerprintSHA256) && boundedText(c.FirecrackerVersion, 128) && boundedText(c.JailerVersion, 128) && digest.MatchString(c.DeviceLayoutSHA256)
}
func (a Artifact) Valid() bool { return a.Bytes > 0 && digest.MatchString(a.SHA256) }
func (m Manifest) Valid() bool {
	if !m.Network.ValidFor(m.Source.NetworkMode) || m.Kind != "execution" || m.Durability != "local-only" || m.SnapshotType != "full" || m.Version != 1 || !identifier.MatchString(m.CheckpointID) || !m.Source.Valid() || !m.Compatibility.Valid() || !m.Resources.Valid() || m.Resources.SHA256() != m.Source.RuntimeProfileSHA256 || m.CreatedAt.IsZero() || m.CreatedAt.Year() < 1970 || m.CreatedAt.Year() > 9999 {
		return false
	}
	_, offset := m.CreatedAt.Zone()
	if offset != 0 {
		return false
	}
	a := m.Artifacts
	if !a.Root.Valid() || !a.Data.Valid() || !a.Memory.Valid() || !a.State.Valid() {
		return false
	}
	disk := m.Resources.DiskMiB << 20
	return a.Root.Bytes <= disk && a.Data.Bytes <= disk-a.Root.Bytes && a.Memory.Bytes == m.Resources.MemoryMiB<<20 && a.State.Bytes <= MaxStateBytes
}
func (m Manifest) Canonical() Manifest { m.CreatedAt = m.CreatedAt.UTC(); return m }
func (m Manifest) SHA256() string {
	m = m.Canonical()
	if !m.Valid() {
		return ""
	}
	raw, e := json.Marshal(m)
	if e != nil {
		return ""
	}
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:])
}

// DecodeManifest accepts only the exact canonical JSON representation. This also
// rejects duplicate fields, trailing whitespace, non-UTC encodings and unknown fields.
func DecodeManifest(raw []byte) (Manifest, error) {
	var m Manifest
	if len(raw) == 0 || len(raw) > MaxManifestBytes {
		return m, ErrManifest
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&m) != nil || !m.Valid() {
		return Manifest{}, ErrManifest
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return Manifest{}, ErrManifest
	}
	canonical, e := json.Marshal(m.Canonical())
	if e != nil || !bytes.Equal(canonical, raw) {
		return Manifest{}, ErrManifest
	}
	return m.Canonical(), nil
}
