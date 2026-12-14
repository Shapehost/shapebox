package checkpointpublication

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/runtimeprofile"
)

// Class is the comparable v1 compatibility tuple in the durable suspend
// design §3.1. Host and boot IDs identify instances and stay in the source
// manifest. Equality alone does not qualify a host for restore.
type Class struct {
	Architecture               string               `json:"architecture"`
	HostKernel                 string               `json:"host_kernel"`
	CPUFingerprintSHA256       string               `json:"cpu_fingerprint_sha256"`
	MicrocodeFingerprintSHA256 string               `json:"microcode_fingerprint_sha256"`
	FirecrackerVersion         string               `json:"firecracker_version"`
	JailerVersion              string               `json:"jailer_version"`
	FirecrackerSHA256          string               `json:"firecracker_sha256"`
	JailerSHA256               string               `json:"jailer_sha256"`
	DeviceLayoutSHA256         string               `json:"device_layout_sha256"`
	KernelSHA256               string               `json:"kernel_sha256"`
	RootFSSHA256               string               `json:"rootfs_sha256"`
	DataDiskSHA256             string               `json:"data_disk_sha256"`
	InitrdSHA256               string               `json:"initrd_sha256,omitempty"`
	ProfileSHA256              string               `json:"profile_sha256"`
	RuntimeProfileSHA256       string               `json:"runtime_profile_sha256"`
	Resources                  runtimeprofile.Shape `json:"resources"`
	NetworkMode                string               `json:"network_mode"`
	KVMPlatformSHA256          string               `json:"kvm_platform_sha256"`
}

var classPlatformDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ClassFor requires the separate KVM platform digest observed at suspend.
// A local manifest alone cannot establish that component.
func ClassFor(m checkpoint.Manifest, kvmPlatformSHA256 string) (Class, error) {
	if !m.Valid() {
		return Class{}, checkpoint.ErrManifest
	}
	if m.Source.NetworkMode != "isolated_no_nic" {
		return Class{}, errors.New("checkpoint class v1 requires isolated_no_nic")
	}
	if !classPlatformDigest.MatchString(kvmPlatformSHA256) {
		return Class{}, errors.New("class_platform_unknown")
	}
	c, s := m.Compatibility, m.Source
	return Class{
		Architecture: c.Architecture, HostKernel: c.HostKernel,
		CPUFingerprintSHA256: c.CPUFingerprintSHA256, MicrocodeFingerprintSHA256: c.MicrocodeFingerprintSHA256,
		FirecrackerVersion: c.FirecrackerVersion, JailerVersion: c.JailerVersion,
		FirecrackerSHA256: s.FirecrackerSHA256, JailerSHA256: s.JailerSHA256,
		DeviceLayoutSHA256: c.DeviceLayoutSHA256,
		KernelSHA256:       s.KernelSHA256, RootFSSHA256: s.RootFSSHA256,
		DataDiskSHA256: s.DataDiskSHA256, InitrdSHA256: s.InitrdSHA256,
		ProfileSHA256: s.ProfileSHA256, RuntimeProfileSHA256: s.RuntimeProfileSHA256,
		Resources: m.Resources, NetworkMode: s.NetworkMode, KVMPlatformSHA256: kvmPlatformSHA256,
	}, nil
}

// SHA256 hashes the tuple in declaration order. Verify a received class
// against ClassFor before using its digest.
func (c Class) SHA256() string {
	if !classPlatformDigest.MatchString(c.KVMPlatformSHA256) || c.NetworkMode != "isolated_no_nic" || !c.Resources.Valid() || c.Resources.SHA256() != c.RuntimeProfileSHA256 {
		return ""
	}
	raw, err := json.Marshal(c)
	if err != nil {
		return ""
	}
	h := sha256.Sum256(append([]byte("checkpoint-class-v1\x00"), raw...))
	return hex.EncodeToString(h[:])
}
