// Package hostruntime provides a fixed Linux smoke lifecycle, never scheduling readiness.
package hostruntime

import (
	"context"
	"time"
)

type Artifact struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}
type Profile struct {
	Version     int      `json:"version"`
	Workspace   string   `json:"workspace"`
	UID         uint32   `json:"uid"`
	GID         uint32   `json:"gid"`
	Firecracker Artifact `json:"firecracker"`
	Jailer      Artifact `json:"jailer"`
	Kernel      Artifact `json:"kernel"`
	RootFS      Artifact `json:"rootfs"`
	DataDisk    Artifact `json:"data_disk"`
}
type Evidence struct {
	GuestReady               bool   `json:"guest_ready"`
	BlockProbeVerified       bool   `json:"block_probe_verified"`
	CleanupVerified          bool   `json:"cleanup_verified"`
	VMState                  string `json:"vm_state"`
	GuestBootID              string `json:"guest_boot_id"`
	RuntimeUID               uint32 `json:"runtime_uid"`
	SeccompMode              int    `json:"seccomp_mode"`
	CgroupVerified           bool   `json:"cgroup_verified"`
	NetworkNamespaceVerified bool   `json:"network_namespace_verified"`
	ChrootVerified           bool   `json:"chroot_verified"`
}
type Receipt struct {
	Version       int       `json:"version"`
	Scope         string    `json:"scope"`
	Ready         bool      `json:"ready"`
	OperationID   string    `json:"operation_id"`
	ProfileSHA256 string    `json:"profile_sha256"`
	StartedAt     time.Time `json:"started_at"`
	CompletedAt   time.Time `json:"completed_at"`
	Success       bool      `json:"success"`
	Evidence      Evidence  `json:"evidence"`
	ErrorCode     string    `json:"error_code,omitempty"`
}
type Runner interface {
	Run(context.Context, Profile, string) (Evidence, error)
}
