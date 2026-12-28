// Package hostruntime provides a fixed Linux smoke lifecycle, never scheduling readiness.
package hostruntime

import (
	"context"
	"github.com/shapehost/shapebox/internal/runtimeprofile"
	"time"
)

type Artifact struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}
type Profile struct {
	AndroidBoot            *AndroidBootProfile   `json:"android_boot,omitempty"`
	PreviewPorts           []uint16              `json:"preview_ports,omitempty"`
	Initrd                 *Artifact             `json:"initrd,omitempty"`
	RuntimeProfile         *runtimeprofile.Shape `json:"runtime_profile,omitempty"`
	RuntimeProfileSHA256   string                `json:"runtime_profile_sha256,omitempty"`
	CgroupRoot             string                `json:"cgroup_root,omitempty"`
	PersistentNetworkMode  string                `json:"persistent_network_mode,omitempty"`
	recoveryStateIdentity  ObjectIdentity
	recoveryStateDirectory string
	recoveryFleetRoot      string
	networkWorkspace       string
	qualificationNetwork   bool

	// QualificationAllowProbeRetry opts the qualification lane's renewal
	// smoke into the bounded allow-probe retry
	// (docs/renewal-smoke-probe-retry.md). It requires the restricted
	// network. Unset, every receipt is byte-identical to REV_S3's; set, a
	// helper older than this field refuses the profile (strict LoadProfile).
	QualificationAllowProbeRetry bool `json:"qualification_allow_probe_retry,omitempty"`

	RestrictedNetwork bool     `json:"restricted_network,omitempty"`
	Version           int      `json:"version"`
	Workspace         string   `json:"workspace"`
	UID               uint32   `json:"uid"`
	GID               uint32   `json:"gid"`
	Firecracker       Artifact `json:"firecracker"`
	Jailer            Artifact `json:"jailer"`
	Kernel            Artifact `json:"kernel"`
	RootFS            Artifact `json:"rootfs"`
	DataDisk          Artifact `json:"data_disk"`
}

// IPv6Observation is diagnostic only. An absent value gives no information
// about the failed measurement in older receipts.
type IPv6Observation string

const (
	IPv6ObservationIncomplete IPv6Observation = "incomplete"
	IPv6ObservationUnverified IPv6Observation = "unverified"
)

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
	// Limits reports the per-guest limits applied to this network (no
	// secrets). Absent in evidence recorded before guest limits existed.
	Limits *runtimeprofile.NetworkLimits `json:"limits,omitempty"`
	// AllowRetry records the one allow-probe retry of this smoke. It is
	// absent when no probe was retried, so such receipts are byte-identical
	// to before. Only the qualification lane's renewal smoke writes it;
	// session and checkpoint evidence refuses it.
	AllowRetry      *AllowProbeRetry `json:"allow_retry,omitempty"`
	IPv6Observation IPv6Observation  `json:"ipv6_observation,omitempty"`
}

// AllowProbeRetry is the record of one allow-probe retry: the stage, the
// pause, both claim tables' counter snapshots (keys "ns/<counter>" and
// "host/<counter>") and both attempts, in order. A verifier recomputes the
// retry's counter precondition from the snapshots.
type AllowProbeRetry struct {
	Stage            string              `json:"stage"`
	BackoffMS        int64               `json:"backoff_ms"`
	CountersBaseline map[string]uint64   `json:"counters_baseline"`
	CountersAtRetry  map[string]uint64   `json:"counters_at_retry"`
	Attempts         []AllowProbeAttempt `json:"attempts"`
}

// AllowProbeAttempt is one allow-probe attempt as the host saw it. An
// attempt that returned no command result (a transport failure) is recorded
// with ExitCode -1, TimedOut false and Passed false.
type AllowProbeAttempt struct {
	ExitCode   int   `json:"exit_code"`
	TimedOut   bool  `json:"timed_out"`
	DurationMS int64 `json:"duration_ms"`
	Passed     bool  `json:"passed"`
}

// appliedLimitsMatch compares the full installed values, including defaults
// filled in for partially specified runtime profiles.
func (n *NetworkEvidence) appliedLimitsMatch(shape runtimeprofile.Shape) bool {
	return n != nil && n.Limits != nil && n.Limits.Complete() && *n.Limits == shape.EffectiveNetworkLimits()
}

// Historical receipts can predate limits only when the shape itself
// predates explicit network settings. Live probes always report limits.
func (n *NetworkEvidence) recordedLimitsMatch(shape runtimeprofile.Shape) bool {
	if n != nil && n.Limits == nil {
		return shape.Network == (runtimeprofile.NetworkLimits{})
	}
	return n.appliedLimitsMatch(shape)
}

// PassedForProfile checks recorded network proof against the admitted shape.
func (n *NetworkEvidence) PassedForProfile(shape runtimeprofile.Shape) bool {
	return shape.Valid() && n.Passed() && n.recordedLimitsMatch(shape)
}

func (n *NetworkEvidence) Passed() bool {
	return n != nil && (n.Limits == nil || n.Limits.Complete()) && n.Mode == "restricted_ipv4_egress" && n.DNS && n.HTTP && n.PrivateDenied && n.MetadataDenied && n.GatewayDenied && n.OtherPortDenied && n.SpoofedIPDenied && n.SpoofedMACDenied && n.IPv6Denied && n.TCP443 && n.FailedStage == "" && n.IPv6Observation == "" && n.Counters["private_drops"] >= 2 && n.Counters["host_drops"] > 0 && n.Counters["other_drops"] > 0 && n.Counters["ip_spoof_drops"] > 0 && n.Counters["mac_spoof_drops"] > 0 && n.Counters["ipv6_drops"] > 0 && n.allowRetryConsistent()
}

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

func (s *StorageEvidence) Passed() bool {
	return s != nil && s.Mode == "xfs_reflink_v1" && s.ProbeBytes == 1<<20 && s.CloneVerified && s.IndependentWrites && s.ReopenedVerified && s.RootImageCloned && s.DataImageCloned && s.SourceImagesUnchanged
}

type Evidence struct {
	NetworkRebind            bool                       `json:"network_rebind,omitempty"`
	CheckpointNetwork        *CheckpointNetworkEvidence `json:"checkpoint_network,omitempty"`
	Storage                  *StorageEvidence           `json:"storage,omitempty"`
	CgroupLimits             map[string]string          `json:"cgroup_limits,omitempty"`
	Network                  *NetworkEvidence           `json:"network,omitempty"`
	GuestReady               bool                       `json:"guest_ready"`
	BlockProbeVerified       bool                       `json:"block_probe_verified"`
	CleanupVerified          bool                       `json:"cleanup_verified"`
	VMState                  string                     `json:"vm_state"`
	GuestBootID              string                     `json:"guest_boot_id"`
	RuntimeUID               uint32                     `json:"runtime_uid"`
	SeccompMode              int                        `json:"seccomp_mode"`
	CgroupVerified           bool                       `json:"cgroup_verified"`
	NetworkNamespaceVerified bool                       `json:"network_namespace_verified"`
	ChrootVerified           bool                       `json:"chroot_verified"`
}
type Receipt struct {
	HostGeneration   *HostGeneration `json:"host_generation,omitempty"`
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
type Runner interface {
	Run(context.Context, Profile, string) (Evidence, error)
}
