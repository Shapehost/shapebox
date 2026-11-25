// Package revs3frozen holds frozen copies of the strict wire types that
// REV_S3 (3cadf7d1) helpers, node agents and control planes decode. It is a
// test fixture: only _test.go files import it, to pin what an older reader
// does with a newer writer's bytes (docs/renewal-smoke-probe-retry.md,
// section 4.5). Never change these types; a later freeze gets its own copy.
//
// Subtrees that did not change are json.RawMessage, so the package imports
// nothing from the repository and every package's tests can use it.
package revs3frozen

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"time"
)

// Decode is the strict decoding every REV_S3 reader uses: unknown fields
// and trailing data are refused.
func Decode(b []byte, out any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if e := d.Decode(out); e != nil {
		return e
	}
	if d.Decode(&struct{}{}) != io.EOF {
		return errors.New("trailing JSON")
	}
	return nil
}

// NetworkEvidence is hostruntime.NetworkEvidence at 3cadf7d1.
type NetworkEvidence struct {
	TCP443           bool              `json:"tcp_443"`
	FailedStage      string            `json:"failed_stage,omitempty"`
	IPv6Denied       bool              `json:"ipv6_denied"`
	Mode             string            `json:"mode"`
	DNS              bool              `json:"dns"`
	HTTP             bool              `json:"http"`
	PrivateDenied    bool              `json:"private_denied"`
	MetadataDenied   bool              `json:"metadata_denied"`
	GatewayDenied    bool              `json:"gateway_denied"`
	OtherPortDenied  bool              `json:"other_port_denied"`
	SpoofedIPDenied  bool              `json:"spoofed_ip_denied"`
	SpoofedMACDenied bool              `json:"spoofed_mac_denied"`
	Counters         map[string]uint64 `json:"counters"`
	Limits           json.RawMessage   `json:"limits,omitempty"`
}

// StorageEvidence is hostruntime.StorageEvidence at 3cadf7d1.
type StorageEvidence struct {
	SourceImagesUnchanged bool   `json:"source_images_unchanged"`
	Mode                  string `json:"mode"`
	ProbeBytes            int64  `json:"probe_bytes"`
	CloneVerified         bool   `json:"clone_verified"`
	IndependentWrites     bool   `json:"independent_writes"`
	ReopenedVerified      bool   `json:"reopened_verified"`
	RootImageCloned       bool   `json:"root_image_cloned"`
	DataImageCloned       bool   `json:"data_image_cloned"`
}

// Evidence is hostruntime.Evidence at 3cadf7d1.
type Evidence struct {
	NetworkRebind            bool              `json:"network_rebind,omitempty"`
	CheckpointNetwork        json.RawMessage   `json:"checkpoint_network,omitempty"`
	Storage                  *StorageEvidence  `json:"storage,omitempty"`
	CgroupLimits             map[string]string `json:"cgroup_limits,omitempty"`
	Network                  *NetworkEvidence  `json:"network,omitempty"`
	GuestReady               bool              `json:"guest_ready"`
	BlockProbeVerified       bool              `json:"block_probe_verified"`
	CleanupVerified          bool              `json:"cleanup_verified"`
	VMState                  string            `json:"vm_state"`
	GuestBootID              string            `json:"guest_boot_id"`
	RuntimeUID               uint32            `json:"runtime_uid"`
	SeccompMode              int               `json:"seccomp_mode"`
	CgroupVerified           bool              `json:"cgroup_verified"`
	NetworkNamespaceVerified bool              `json:"network_namespace_verified"`
	ChrootVerified           bool              `json:"chroot_verified"`
}

// Receipt is hostruntime.Receipt at 3cadf7d1.
type Receipt struct {
	HostGeneration   json.RawMessage `json:"host_generation,omitempty"`
	GenerationSHA256 string          `json:"generation_sha256,omitempty"`
	Version          int             `json:"version"`
	Scope            string          `json:"scope"`
	Ready            bool            `json:"ready"`
	OperationID      string          `json:"operation_id"`
	ProfileSHA256    string          `json:"profile_sha256"`
	StartedAt        time.Time       `json:"started_at"`
	CompletedAt      time.Time       `json:"completed_at"`
	Success          bool            `json:"success"`
	Evidence         Evidence        `json:"evidence"`
	ErrorCode        string          `json:"error_code,omitempty"`
}

// SmokeResponse is localhelper.SmokeResponse at 3cadf7d1.
type SmokeResponse struct {
	Version int     `json:"version"`
	Scope   string  `json:"scope"`
	Ready   bool    `json:"ready"`
	Receipt Receipt `json:"receipt"`
}

// LookupResponse is localhelper.LookupResponse at 3cadf7d1.
type LookupResponse struct {
	Version     int      `json:"version"`
	Scope       string   `json:"scope"`
	Ready       bool     `json:"ready"`
	OperationID string   `json:"operation_id"`
	Fenced      bool     `json:"fenced"`
	Found       bool     `json:"found"`
	Receipt     *Receipt `json:"receipt,omitempty"`
}

// Artifact is hostruntime.Artifact at 3cadf7d1.
type Artifact struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

// Profile is hostruntime.Profile's wire form at 3cadf7d1: the smoke profile
// LoadProfile reads strictly, and the fleet_profile that durable helper
// records embed.
type Profile struct {
	AndroidBoot           json.RawMessage `json:"android_boot,omitempty"`
	PreviewPorts          []uint16        `json:"preview_ports,omitempty"`
	Initrd                *Artifact       `json:"initrd,omitempty"`
	RuntimeProfile        json.RawMessage `json:"runtime_profile,omitempty"`
	RuntimeProfileSHA256  string          `json:"runtime_profile_sha256,omitempty"`
	CgroupRoot            string          `json:"cgroup_root,omitempty"`
	PersistentNetworkMode string          `json:"persistent_network_mode,omitempty"`
	RestrictedNetwork     bool            `json:"restricted_network,omitempty"`
	Version               int             `json:"version"`
	Workspace             string          `json:"workspace"`
	UID                   uint32          `json:"uid"`
	GID                   uint32          `json:"gid"`
	Firecracker           Artifact        `json:"firecracker"`
	Jailer                Artifact        `json:"jailer"`
	Kernel                Artifact        `json:"kernel"`
	RootFS                Artifact        `json:"rootfs"`
	DataDisk              Artifact        `json:"data_disk"`
}
